// zygote_inject.cpp
// Week 4 — AetherScope: Zygote child process injection
// Technique: ptrace(PTRACE_SEIZE) Zygote → catch PTRACE_EVENT_FORK
//            → inject memfd library into child BEFORE specializeAppProcess()
//
// Build:
//   $NDK/x86_64-linux-android33-clang++ zygote_inject.cpp payload_embedded.o
//       -ldl -static-libstdc++ -o zygote_inject
//
// Run on device (as root):
//   /data/local/tmp/zygote_inject

#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <stdint.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <signal.h>
#include<elf.h>
// ═══════════════════════════════════════════════════════════════
// Embedded payload (linked via objcopy from libpayload.so)
// ═══════════════════════════════════════════════════════════════
extern "C" {
    extern const char _binary_libpayload_so_start[];
    extern const char _binary_libpayload_so_end[];
}

// ═══════════════════════════════════════════════════════════════
// Remote memory read / write helpers
// ═══════════════════════════════════════════════════════════════

void remote_read(pid_t pid, uint64_t addr, void* buf, size_t len) {
    uint8_t* dst = (uint8_t*)buf;
    size_t done = 0;
    while (done < len) {
        errno = 0;
        long val = ptrace(PTRACE_PEEKTEXT, pid,
                          (void*)(addr + done), NULL);
        if (errno != 0) {
            fprintf(stderr, "[-] remote_read: PEEKTEXT @ 0x%lx failed: %s\n",
                    addr + done, strerror(errno));
            return;
        }
        size_t chunk = (len - done < 8) ? (len - done) : 8;
        memcpy(dst + done, &val, chunk);
        done += chunk;
    }
}

void remote_write(pid_t pid, uint64_t addr, const void* buf, size_t len) {
    const uint8_t* src = (const uint8_t*)buf;
    size_t done = 0;
    while (done < len) {
        long val = 0;
        size_t chunk = (len - done < 8) ? (len - done) : 8;
        if (chunk < 8) {
            // Partial word — read existing bytes first
            errno = 0;
            val = ptrace(PTRACE_PEEKTEXT, pid,
                         (void*)(addr + done), NULL);
            if (errno != 0) {
                fprintf(stderr, "[-] remote_write PEEK failed: %s\n",
                        strerror(errno));
                return;
            }
        }
        memcpy(&val, src + done, chunk);
        if (ptrace(PTRACE_POKETEXT, pid,
                   (void*)(addr + done), (void*)val) < 0) {
            fprintf(stderr, "[-] remote_write: POKETEXT @ 0x%lx failed: %s\n",
                    addr + done, strerror(errno));
            return;
        }
        done += chunk;
    }
}

// ═══════════════════════════════════════════════════════════════
// Find an executable region in remote process (for shellcode)
// ═══════════════════════════════════════════════════════════════

uint64_t find_exec_region(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE* f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "[-] Cannot open %s: %s\n", path, strerror(errno));
        return 0;
    }
    char line[512];
    uint64_t result = 0;
    while (fgets(line, sizeof(line), f)) {
        uint64_t start, end;
        char perms[8], name[256] = {0};
        sscanf(line, "%lx-%lx %7s %*x %*x:%*x %*d %255s",
               &start, &end, perms, name);
        // r-xp region in libc — safe to temporarily patch
        if (perms[0] == 'r' && perms[1] == '-' &&
            perms[2] == 'x' && perms[3] == 'p' &&
            strstr(name, "libc.so") &&
            (end - start) > 64) {
            // Use 32 bytes before the end of the section
            // (avoids function prologues at start)
            result = end - 32;
            printf("[*] Exec region for shellcode: 0x%lx (in %s)\n",
                   result, name);
            break;
        }
    }
    fclose(f);
    return result;
}

// ═══════════════════════════════════════════════════════════════
// Remote call — execute a function in remote process via ptrace
// Supports up to 3 arguments (x86_64: RDI, RSI, RDX)
// Handles RSP 16-byte alignment (required by x86_64 ABI)
// Injects shellcode into executable region (not original RIP)
// ═══════════════════════════════════════════════════════════════

uint64_t remote_call(pid_t pid, uint64_t func,
                     uint64_t a1, uint64_t a2, uint64_t a3) {
    // Save complete register state
    struct user_regs_struct regs, saved;
    struct iovec iov = { &regs, sizeof(regs) };
    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) < 0) {
        fprintf(stderr, "[-] remote_call: GETREGSET failed: %s\n",
                strerror(errno));
        return 0;
    }
    memcpy(&saved, &regs, sizeof(regs));

    // Find executable region for shellcode placement
    uint64_t exec_addr = find_exec_region(pid);
    if (!exec_addr) {
        fprintf(stderr, "[-] remote_call: no exec region found\n");
        return 0;
    }

    // Save original code (16 bytes — enough for our shellcode)
    long orig[2];
    orig[0] = ptrace(PTRACE_PEEKTEXT, pid, (void*)exec_addr, NULL);
    orig[1] = ptrace(PTRACE_PEEKTEXT, pid, (void*)(exec_addr + 8), NULL);

    // Shellcode: call rax; int3; nop...
    //   FF D0 = call rax  (call register-indirect)
    //   CC    = int3      (software breakpoint → SIGTRAP)
    //   90... = nop padding
    uint8_t shellcode[16] = {
        0xFF, 0xD0,                               // call rax
        0xCC,                                     // int3
        0x90, 0x90, 0x90, 0x90, 0x90,            // nop
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90
    };
    remote_write(pid, exec_addr, shellcode, sizeof(shellcode));

    // Fix RSP alignment — x86_64 ABI requirement:
    //   RSP must be 16-byte aligned BEFORE a call instruction.
    //   Since call pushes 8-byte return address, RSP inside
    //   callee will be 16-byte aligned if we set:
    //   RSP = (RSP & ~0xF) - 8   before the call
    // uint64_t aligned_rsp = (regs.rsp & ~0xFULL) - 8;
    uint64_t aligned_rsp = (regs.rsp & ~0xFULL);

    // Set up function call
    regs.rip = exec_addr;   // redirect execution to our shellcode
    regs.rax = func;        // function to call
    regs.rdi = a1;          // arg1
    regs.rsi = a2;          // arg2
    regs.rdx = a3;          // arg3
    regs.rsp = aligned_rsp; // aligned stack

    struct iovec iov2 = { &regs, sizeof(regs) };
    ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov2);

    // Resume — target runs our shellcode
    ptrace(PTRACE_CONT, pid, NULL, NULL);
    int status;
    waitpid(pid, &status, 0);

    // Should stop on int3 (SIGTRAP)
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        fprintf(stderr, "[-] remote_call: unexpected stop signal=%d\n",
                WSTOPSIG(status));
        struct user_regs_struct crash_regs;
    struct iovec crash_iov = {
        &crash_regs,
        sizeof(crash_regs)
    };

    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &crash_iov) == 0) {
        fprintf(stderr,
            "[-] remote_call crashed: signal=%d\n"
            "    RIP=0x%llx\n"
            "    RSP=0x%llx\n"
            "    RAX=0x%llx\n"
            "    RDI=0x%llx\n"
            "    RSI=0x%llx\n"
            "    RDX=0x%llx\n",
            WSTOPSIG(status),
            (unsigned long long)crash_regs.rip,
            (unsigned long long)crash_regs.rsp,
            (unsigned long long)crash_regs.rax,
            (unsigned long long)crash_regs.rdi,
            (unsigned long long)crash_regs.rsi,
            (unsigned long long)crash_regs.rdx);
    }
        // Restore and bail
        ptrace(PTRACE_POKETEXT, pid, (void*)exec_addr, (void*)orig[0]);
        ptrace(PTRACE_POKETEXT, pid, (void*)(exec_addr + 8), (void*)orig[1]);
        struct iovec iovR = { &saved, sizeof(saved) };
        ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iovR);
        return 0;
    }

    // Read return value from RAX
    struct user_regs_struct result_regs;
    struct iovec iov3 = { &result_regs, sizeof(result_regs) };
    ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov3);
    uint64_t retval = result_regs.rax;

    // Restore original code and register state
    ptrace(PTRACE_POKETEXT, pid, (void*)exec_addr, (void*)orig[0]);
    ptrace(PTRACE_POKETEXT, pid, (void*)(exec_addr + 8), (void*)orig[1]);
    struct iovec iov4 = { &saved, sizeof(saved) };
    ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov4);

    return retval;
}

// ═══════════════════════════════════════════════════════════════
// Remote mmap — allocate RW memory in remote process via syscall
// Uses syscall injection (not function call) to bypass namespace
// ═══════════════════════════════════════════════════════════════

uint64_t remote_mmap(pid_t pid, size_t size) {
    struct user_regs_struct regs, saved;
    struct iovec iov = { &regs, sizeof(regs) };
    ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov);
    memcpy(&saved, &regs, sizeof(regs));

    uint64_t exec_addr = find_exec_region(pid);
    if (!exec_addr) return 0;

    // Save original code
    long orig = ptrace(PTRACE_PEEKTEXT, pid, (void*)exec_addr, NULL);

    // Shellcode: syscall; int3
    //   0F 05 = syscall
    //   CC    = int3
    uint8_t sc[] = { 0x0F, 0x05, 0xCC, 0x90,
                     0x90, 0x90, 0x90, 0x90 };
    remote_write(pid, exec_addr, sc, sizeof(sc));

    // Set up mmap syscall arguments
    // mmap(NULL, size, PROT_READ|PROT_WRITE,
    //      MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
    regs.rip = exec_addr;
    regs.rax = 9;              // SYS_mmap
    regs.rdi = 0;              // addr = NULL (kernel chooses)
    regs.rsi = size;           // length
    regs.rdx = 3;              // PROT_READ | PROT_WRITE
    regs.r10 = 0x22;           // MAP_PRIVATE | MAP_ANONYMOUS
    regs.r8  = (uint64_t)-1;   // fd = -1 (anonymous)
    regs.r9  = 0;              // offset = 0
    regs.rsp = (saved.rsp & ~0xFULL) - 8;

    struct iovec iov2 = { &regs, sizeof(regs) };
    ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov2);
    ptrace(PTRACE_CONT, pid, NULL, NULL);

    int status;
    waitpid(pid, &status, 0);

    struct user_regs_struct res;
    struct iovec iov3 = { &res, sizeof(res) };
    ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov3);
    uint64_t mapped_addr = res.rax;

    // Restore
    ptrace(PTRACE_POKETEXT, pid, (void*)exec_addr, (void*)orig);
    struct iovec iov4 = { &saved, sizeof(saved) };
    ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov4);

    return mapped_addr;
}

// ═══════════════════════════════════════════════════════════════
// Remote munmap — free memory allocated by remote_mmap
// ═══════════════════════════════════════════════════════════════

void remote_munmap(pid_t pid, uint64_t addr, size_t size) {
    struct user_regs_struct regs, saved;
    struct iovec iov = { &regs, sizeof(regs) };
    ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov);
    memcpy(&saved, &regs, sizeof(regs));

    uint64_t exec_addr = find_exec_region(pid);
    if (!exec_addr) return;

    long orig = ptrace(PTRACE_PEEKTEXT, pid, (void*)exec_addr, NULL);
    uint8_t sc[] = { 0x0F, 0x05, 0xCC, 0x90,
                     0x90, 0x90, 0x90, 0x90 };
    remote_write(pid, exec_addr, sc, sizeof(sc));

    regs.rip = exec_addr;
    regs.rax = 11;     // SYS_munmap
    regs.rdi = addr;
    regs.rsi = size;
    regs.rsp = (saved.rsp & ~0xFULL) - 8;

    struct iovec iov2 = { &regs, sizeof(regs) };
    ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov2);
    ptrace(PTRACE_CONT, pid, NULL, NULL);

    int status;
    waitpid(pid, &status, 0);

    ptrace(PTRACE_POKETEXT, pid, (void*)exec_addr, (void*)orig);
    struct iovec iov4 = { &saved, sizeof(saved) };
    ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov4);
}

// ═══════════════════════════════════════════════════════════════
// Find function address in remote process
// Method: our_func_addr - our_lib_base + remote_lib_base
// ═══════════════════════════════════════════════════════════════

uint64_t find_remote_func(pid_t pid, const char* lib,
                          const char* func) {
    // Find in our own process first
    void* raw = dlsym(RTLD_DEFAULT, func);
    if (!raw) {
        void* h = dlopen(lib, RTLD_NOW | RTLD_NOLOAD);
        if (h) {
            raw = dlsym(h, func);
            dlclose(h);
        }
    }
    uint64_t our_addr = (uint64_t)(uintptr_t)raw;
    if (!our_addr) {
        fprintf(stderr, "[-] find_remote_func: %s not found locally\n",
                func);
        return 0;
    }

    // Find our library base
    uint64_t our_base = 0;
    FILE* f = fopen("/proc/self/maps", "r");
    char line[512];
    while (f && fgets(line, sizeof(line), f)) {
        uint64_t start, end;
        char perms[8], name[256] = {0};
        sscanf(line, "%lx-%lx %7s %*x %*x:%*x %*d %255s",
               &start, &end, perms, name);
        if (strstr(name, lib) &&
            perms[0] == 'r' && perms[2] == 'x') {
            our_base = start;
            break;
        }
    }
    if (f) fclose(f);

    if (!our_base) {
        fprintf(stderr, "[-] find_remote_func: %s base not found\n", lib);
        return 0;
    }

    uint64_t offset = our_addr - our_base;

    // Find remote library base
    uint64_t remote_base = 0;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    f = fopen(path, "r");
    while (f && fgets(line, sizeof(line), f)) {
        uint64_t start, end;
        char perms[8], name[256] = {0};
        sscanf(line, "%lx-%lx %7s %*x %*x:%*x %*d %255s",
               &start, &end, perms, name);
        if (strstr(name, lib) &&
            perms[0] == 'r' && perms[2] == 'x') {
            remote_base = start;
            break;
        }
    }
    if (f) fclose(f);

    if (!remote_base) {
        fprintf(stderr, "[-] find_remote_func: %s not in remote maps\n",
                lib);
        return 0;
    }

    uint64_t result = remote_base + offset;
    printf("[*]   %s::%s local=0x%lx remote=0x%lx offset=0x%lx\n",
           lib, func, our_addr, result, offset);
    return result;
}

// ── Make child create its OWN memfd via ptrace syscall injection
// Returns the fd number INSIDE the child's process
int remote_memfd_create(pid_t child, const char* name) {
    // First write the name string into child's memory
    uint64_t scratch = remote_mmap(child, 4096);
    if (!scratch) return -1;

    remote_write(child, scratch, (void*)name, strlen(name) + 1);

    // Inject memfd_create syscall into child
    struct user_regs_struct regs, saved;
    struct iovec iov = { &regs, sizeof(regs) };
    ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov);
    memcpy(&saved, &regs, sizeof(regs));

    uint64_t exec_addr = find_exec_region(child);
    long orig = ptrace(PTRACE_PEEKTEXT, child, (void*)exec_addr, NULL);

    // syscall; int3
    uint8_t sc[] = { 0x0F, 0x05, 0xCC, 0x90,
                     0x90, 0x90, 0x90, 0x90 };
    remote_write(child, exec_addr, sc, sizeof(sc));

    regs.rip = exec_addr;
    regs.rax = 319;          // SYS_memfd_create on x86_64
    regs.rdi = scratch;      // name (in child's memory)
    regs.rsi = 0;            // flags = 0 (NOT MFD_CLOEXEC — child needs it)
    regs.rsp = (saved.rsp & ~0xFULL) - 8;

    struct iovec iov2 = { &regs, sizeof(regs) };
    ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov2);
    ptrace(PTRACE_CONT, child, NULL, NULL);

    int status;
    waitpid(child, &status, 0);

    struct user_regs_struct res;
    struct iovec iov3 = { &res, sizeof(res) };
    ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov3);
    int child_fd = (int)res.rax;

    // Restore
    ptrace(PTRACE_POKETEXT, child, (void*)exec_addr, (void*)orig);
    struct iovec iov4 = { &saved, sizeof(saved) };
    ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov4);
    remote_munmap(child, scratch, 4096);

    return child_fd;
}

// ── Write payload bytes into child's memfd
// via /proc/<child>/mem (direct memory write, fastest method)
bool write_payload_to_child_memfd(pid_t child, int child_fd,
                                   const char* data, size_t size) {
    // Get the address of the fd's backing memory
    // by reading /proc/<child>/fdinfo/<fd>
    char fdinfo_path[64];
    snprintf(fdinfo_path, sizeof(fdinfo_path),
             "/proc/%d/fdinfo/%d", child, child_fd);
    FILE* f = fopen(fdinfo_path, "r");
    if (!f) {
        fprintf(stderr, "[-] Cannot open %s: %s\n",
                fdinfo_path, strerror(errno));
        return false;
    }
    fclose(f);

    // Use pwrite to /proc/<child>/mem to write payload
    // First find where the memfd is mapped in child
    // (it won't be mapped yet — memfd is a file, not a mapping)
    // So instead: use remote write syscall (pwrite64) to write to fd

    // Make child call pwrite64(child_fd, buf_addr, size, 0)
    // But we need the data in child's memory first...
    // Simpler: use write() in chunks via ptrace

    // Actually simplest: write via /proc/<child>/mem directly to
    // child's writable memory, then have child write() to its fd

    // Step 1: allocate buffer in child
    uint64_t child_buf = remote_mmap(child, size + 8);
    if (!child_buf) return false;

    // Step 2: write payload into child's buffer via PTRACE_POKETEXT
    printf("[*] Writing %zu bytes to child buffer at 0x%lx\n",
           size, child_buf);
    remote_write(child, child_buf, (void*)data, size);

    // Step 3: make child call write(child_fd, child_buf, size)
    uint64_t remote_write_fn = find_remote_func(child,
                                                 "libc.so", "write");
    if (!remote_write_fn) {
        remote_munmap(child, child_buf, size + 8);
        return false;
    }

    uint64_t written = remote_call(child, remote_write_fn,
                                   (uint64_t)child_fd,
                                   child_buf,
                                   (uint64_t)size);
    printf("[*] write() returned: %llu (expected %zu)\n", written, size);

    remote_munmap(child, child_buf, size + 8);
    return (written == size);
}

// ═══════════════════════════════════════════════════════════════
// Core injection logic — called for each Zygote child
// ═══════════════════════════════════════════════════════════════

void inject_into_child(pid_t child, int payload_fd) {
    printf("\n[+] ──────────────────────────────────────\n");
    printf("[+] Injecting into child PID %d\n", child);
    printf("[+] ──────────────────────────────────────\n");

    size_t payload_size = (size_t)(
        _binary_libpayload_so_end - _binary_libpayload_so_start);

    // ── Step 1: Sanity check first ─────────────────────────
    uint64_t remote_getpid = find_remote_func(child, "libc.so", "getpid");
    if (!remote_getpid) {
        fprintf(stderr, "[-] Cannot find getpid in child\n");
        return;
    }
    uint64_t pid_check = remote_call(child, remote_getpid, 0, 0, 0);
    printf("[*] Sanity: remote getpid()=%llu expected=%d → %s\n",
           pid_check, child,
           pid_check == (uint64_t)child ? "OK ✓" : "FAIL ✗");
    if (pid_check != (uint64_t)child) {
        fprintf(stderr, "[-] Sanity check failed\n");
        return;
    }

    // ── Step 2: Make child create its OWN memfd ────────────
    //    This avoids SELinux cross-process fd access entirely.
    //    Child calls memfd_create() inside its own process.
    printf("[*] Making child create its own memfd...\n");

    // Allocate temp scratch for memfd name string
    uint64_t name_scratch = remote_mmap(child, 64);
    if (!name_scratch) {
        fprintf(stderr, "[-] remote_mmap for name failed\n");
        return;
    }
    const char* memfd_name = "jit_payload";
    remote_write(child, name_scratch,
                 (void*)memfd_name, strlen(memfd_name) + 1);

    // Inject SYS_memfd_create syscall into child
    struct user_regs_struct r2, s2;
    struct iovec iv2 = { &r2, sizeof(r2) };
    ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iv2);
    memcpy(&s2, &r2, sizeof(r2));

    uint64_t ea2 = find_exec_region(child);
    if (!ea2) {
        fprintf(stderr, "[-] No exec region found\n");
        remote_munmap(child, name_scratch, 64);
        return;
    }
    long oc2 = ptrace(PTRACE_PEEKTEXT, child, (void*)ea2, NULL);

    // syscall; int3; nop...
    uint8_t sc2[] = {
        0x0F, 0x05,                               // syscall
        0xCC,                                     // int3
        0x90, 0x90, 0x90, 0x90, 0x90             // nop
    };
    remote_write(child, ea2, sc2, sizeof(sc2));

    r2.rip = ea2;
    r2.rax = 319;            // SYS_memfd_create (x86_64)
    r2.rdi = name_scratch;   // name string in child's memory
    r2.rsi = 0;              // flags = 0 (NOT MFD_CLOEXEC — child must keep fd)
    r2.rsp = (s2.rsp & ~0xFULL) - 8;
    struct iovec iv2b = { &r2, sizeof(r2) };
    ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iv2b);
    ptrace(PTRACE_CONT, child, NULL, NULL);

    int st2;
    waitpid(child, &st2, 0);

    struct user_regs_struct r2r;
    struct iovec iv2c = { &r2r, sizeof(r2r) };
    ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iv2c);
    int child_memfd = (int)r2r.rax;

    // Restore original code and registers
    ptrace(PTRACE_POKETEXT, child, (void*)ea2, (void*)oc2);
    struct iovec iv2d = { &s2, sizeof(s2) };
    ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iv2d);
    remote_munmap(child, name_scratch, 64);

    printf("[*] Child created memfd fd=%d\n", child_memfd);
    if (child_memfd < 0) {
        fprintf(stderr, "[-] Child memfd_create failed (ret=%d)\n",
                child_memfd);
        return;
    }

    // ── Step 3: Write payload into child's memfd ───────────
    //    Allocate buffer in child, write payload via PTRACE_POKETEXT,
    //    then have child call write(child_memfd, buf, size)
    printf("[*] Writing payload (%zu bytes) to child's memfd...\n",
           payload_size);

    uint64_t pay_buf = remote_mmap(child, payload_size + 8);
    if (!pay_buf) {
        fprintf(stderr, "[-] remote_mmap for payload failed\n");
        return;
    }
    printf("[*] Child payload buffer at 0x%lx\n", pay_buf);

    // Write payload bytes into child's buffer via PTRACE_POKETEXT
    remote_write(child, pay_buf,
                 (void*)_binary_libpayload_so_start, payload_size);

    // Verify first 4 bytes (ELF magic: 7F 45 4C 46)
    uint32_t magic = 0;
    remote_read(child, pay_buf, &magic, 4);
    printf("[*] ELF magic in child: 0x%08x (expected 0x464c457f)\n",
           magic);
    if (magic != 0x464c457f) {
        fprintf(stderr, "[-] ELF magic mismatch — payload write failed\n");
        remote_munmap(child, pay_buf, payload_size + 8);
        return;
    }

    // Have child call write(child_memfd, pay_buf, payload_size)
    uint64_t remote_write_fn = find_remote_func(child,
                                                 "libc.so", "write");
    if (!remote_write_fn) {
        fprintf(stderr, "[-] Cannot find write() in child\n");
        remote_munmap(child, pay_buf, payload_size + 8);
        return;
    }
    uint64_t bytes_written = remote_call(child, remote_write_fn,
                                         (uint64_t)child_memfd,
                                         pay_buf,
                                         (uint64_t)payload_size);
    printf("[*] write(child_memfd) → %llu bytes (expected %zu)\n",
           bytes_written, payload_size);
    remote_munmap(child, pay_buf, payload_size + 8);

    if (bytes_written != payload_size) {
        fprintf(stderr, "[-] write to child memfd incomplete\n");
        return;
    }

    // ── Step 4: Build dlopen path using child's OWN fd ─────
    //    /proc/self/fd/<n> is always accessible from self —
    //    no SELinux cross-process restriction applies here
    char memfd_path[64];
    snprintf(memfd_path, sizeof(memfd_path),
             "/proc/self/fd/%d", child_memfd);
    printf("[*] Child will dlopen: %s\n", memfd_path);

    // ── (rest of inject_into_child continues unchanged) ────
    // Allocate scratch for path string
    uint64_t remote_mem = remote_mmap(child, 4096);
    if (!remote_mem) {
        fprintf(stderr, "[-] remote_mmap for path failed\n");
        return;
    }
    remote_write(child, remote_mem,
                 memfd_path, strlen(memfd_path) + 1);

    // Verify path write
    char verify[64] = {0};
    remote_read(child, remote_mem, verify, strlen(memfd_path) + 1);
    printf("[*] Path verified in child: '%s'\n", verify);

    // Find dlopen
    uint64_t remote_dlopen = find_remote_func(child,
                                              "libdl.so", "dlopen");
    if (!remote_dlopen) {
        printf("[*] Trying libc.so for dlopen...\n");
        remote_dlopen = find_remote_func(child, "libc.so", "dlopen");
    }
    if (!remote_dlopen) {
        fprintf(stderr, "[-] Cannot find dlopen in child\n");
        remote_munmap(child, remote_mem, 4096);
        return;
    }

    // Call dlopen in child
    printf("[*] Calling dlopen in child...\n");
    uint64_t handle = remote_call(child, remote_dlopen,
                                  remote_mem, RTLD_NOW, 0);
    printf("[*] dlopen handle: 0x%lx\n", handle);

    if (handle != 0) {
        printf("[+] ✓ INJECTION SUCCESS into PID %d!\n", child);
    } else {
        // Get dlerror from child
        uint64_t remote_dlerror = find_remote_func(child,
                                                    "libdl.so", "dlerror");
        if (!remote_dlerror)
            remote_dlerror = find_remote_func(child, "libc.so", "dlerror");
        if (remote_dlerror) {
            uint64_t err_ptr = remote_call(child, remote_dlerror, 0, 0, 0);
            if (err_ptr) {
                char err[256] = {0};
                remote_read(child, err_ptr, err, sizeof(err)-1);
                printf("[!] child dlerror: %s\n", err);
            } else {
                printf("[!] dlerror returned NULL\n");
            }
        }
        printf("[-] dlopen returned NULL in PID %d\n", child);
    }

    // Check maps for memfd entry
    printf("[*] Checking child maps for memfd entry:\n");
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", child);
    FILE* maps = fopen(maps_path, "r");
    char line[512];
    bool found = false;
    while (maps && fgets(line, sizeof(line), maps)) {
        if (strstr(line, "jit_payload") ||
            strstr(line, "libpayload")) {
            printf("    FOUND: %s", line);
            found = true;
        }
    }
    if (maps) fclose(maps);
    if (!found) printf("    (payload not visible in maps)\n");

    remote_munmap(child, remote_mem, 4096);
    printf("[+] ── Done with PID %d ─────────────────\n\n", child);
}
// ═══════════════════════════════════════════════════════════════
// Find Zygote PID by scanning /proc/*/cmdline
// ═══════════════════════════════════════════════════════════════

pid_t find_zygote() {
    DIR* d = opendir("/proc");
    if (!d) {
        perror("[-] opendir /proc");
        return -1;
    }

    struct dirent* e;
    pid_t zygote_pid = -1;

    while ((e = readdir(d)) != NULL) {
        // Skip non-numeric entries
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;

        int pid = atoi(e->d_name);
        if (pid <= 1) continue;

        char path[64];
        snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
        FILE* f = fopen(path, "r");
        if (!f) continue;

        char cmdline[256] = {0};
        fread(cmdline, 1, sizeof(cmdline) - 1, f);
        fclose(f);

        // Look for zygote64 (64-bit) or zygote (32-bit)
        if (strcmp(cmdline, "zygote64") == 0 ||
            strcmp(cmdline, "zygote") == 0) {
            zygote_pid = pid;
            printf("[+] Found Zygote: PID=%d name='%s'\n",
                   pid, cmdline);
            break;
        }
    }
    closedir(d);

    if (zygote_pid < 0) {
        fprintf(stderr, "[-] Zygote not found in /proc\n");
        fprintf(stderr, "[-] Make sure you are running as root\n");
    }
    return zygote_pid;
}

// ═══════════════════════════════════════════════════════════════
// Main — seize Zygote, watch for forks, inject into each child
// ═══════════════════════════════════════════════════════════════

int main() {
    printf("╔══════════════════════════════════════════╗\n");
    printf("║  AetherScope — Zygote Injection Module   ║\n");
    printf("║  Week 4: memfd + ptrace injection        ║\n");
    printf("╚══════════════════════════════════════════╝\n\n");

    // ── 1. Create memfd with embedded payload ──────────────
    size_t payload_size = (size_t)(
        _binary_libpayload_so_end - _binary_libpayload_so_start);

    int payload_fd = (int)syscall(SYS_memfd_create,
                                  "jit_cache", MFD_CLOEXEC);
    if (payload_fd < 0) {
        perror("[-] memfd_create");
        return 1;
    }

    if (write(payload_fd, _binary_libpayload_so_start,
              payload_size) != (ssize_t)payload_size) {
        perror("[-] write payload to memfd");
        return 1;
    }
    printf("[*] Payload memfd: fd=%d size=%zu bytes\n",
           payload_fd, payload_size);
    printf("[*] Accessible via: /proc/%d/fd/%d\n",
           (int)getpid(), payload_fd);

    // ── 2. Find Zygote ─────────────────────────────────────
    pid_t zygote_pid = find_zygote();
    if (zygote_pid < 0) return 1;

    // ── 3. Seize Zygote with fork tracing ─────────────────
    //
    // PTRACE_SEIZE vs PTRACE_ATTACH:
    //   ATTACH sends SIGSTOP → Zygote pauses → apps stop spawning
    //   SEIZE  does NOT stop Zygote → transparent monitoring
    //
    // PTRACE_O_TRACEFORK: auto-attach to children on fork()
    // PTRACE_O_TRACECLONE: auto-attach on clone() (used by threads)
    // PTRACE_O_TRACEVFORK: auto-attach on vfork()
    long seize_opts = PTRACE_O_TRACEFORK |
                      PTRACE_O_TRACEVFORK |
                      PTRACE_O_TRACECLONE;

    if (ptrace(PTRACE_SEIZE, zygote_pid, NULL,
               (void*)seize_opts) < 0) {
        perror("[-] PTRACE_SEIZE on Zygote");
        fprintf(stderr, "[-] Make sure you are root and "
                "ptrace is not blocked by SELinux\n");
        return 1;
    }
    printf("[+] Seized Zygote PID=%d (non-disruptive)\n", zygote_pid);
    printf("[*] Waiting for app spawns (fork events)...\n");
    printf("[*] Launch any app on the device to trigger injection\n\n");

    // ── 4. Event loop — catch fork events ─────────────────
    int injection_count = 0;

    while (1) {
        int status;
        // waitpid(-1, ...) waits for ANY child (Zygote or its children)
        pid_t stopped = waitpid(-1, &status, 0);
        if (stopped < 0) {
            if (errno == EINTR) continue;  // interrupted by signal
            perror("[-] waitpid");
            break;
        }

        if (!WIFSTOPPED(status)) {
            // Process exited or was killed — ignore
            printf("[*] PID %d exited/killed\n", stopped);
            continue;
        }

        int sig = WSTOPSIG(status);
        // Extract ptrace event from high bits of status
        int event = (status >> 16) & 0xFF;

        if (event == PTRACE_EVENT_FORK ||
            event == PTRACE_EVENT_VFORK ||
            event == PTRACE_EVENT_CLONE) {
            // A new child was just created and is stopped
            unsigned long child_pid = 0;
            ptrace(PTRACE_GETEVENTMSG, stopped, NULL, &child_pid);

            printf("[+] Fork event: parent=%d → child=%lu\n",
                   stopped, child_pid);

            // Wait for child to fully stop before injecting
            int child_status;
            waitpid((pid_t)child_pid, &child_status, 0);

            // ─── INJECTION WINDOW ───────────────────────────
            // Child is stopped HERE:
            //   • Before specializeAppProcess()
            //   • Before seccomp filter installed
            //   • Before uid/gid changed
            //   • Before namespace restrictions applied
            // This is the ONLY safe window to inject
            // inject_into_child((pid_t)child_pid, payload_fd);
            ptrace(PTRACE_DETACH, (pid_t)child_pid, NULL, NULL);
            usleep(200000);  // wait 200ms for specialize to finish
            if (ptrace(PTRACE_ATTACH, (pid_t)child_pid, NULL, NULL) == 0) {
                int cs; waitpid((pid_t)child_pid, &cs, 0);
                inject_into_child((pid_t)child_pid, payload_fd);
                ptrace(PTRACE_DETACH, (pid_t)child_pid, NULL, NULL);
            }
            injection_count++;
            printf("[*] Total injections: %d\n", injection_count);
            // ─── END INJECTION WINDOW ───────────────────────

            // Resume child — it continues to specializeAppProcess()
            // and becomes the actual app process
            ptrace(PTRACE_DETACH, (pid_t)child_pid, NULL, NULL);
            printf("[*] Detached from child %lu, it continues normally\n\n",
                   child_pid);
        } else {
            // Regular stop (signal delivery, syscall-stop, etc.)
            // Resume Zygote with the signal (if any)
            int fwd_sig = (sig == SIGTRAP) ? 0 : sig;
            ptrace(PTRACE_CONT, stopped, NULL, (void*)(long)fwd_sig);
        }
    }

    // ── 5. Cleanup ─────────────────────────────────────────
    printf("[*] Detaching from Zygote...\n");
    ptrace(PTRACE_DETACH, zygote_pid, NULL, NULL);
    close(payload_fd);
    printf("[*] Done. Total apps injected: %d\n", injection_count);
    return 0;
}