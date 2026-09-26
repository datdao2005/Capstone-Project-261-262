#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>
#include<elf.h>

//find the address of getpid() in target process by reading proc/<pid>/maps
u_int64_t get_addr(pid_t pid, const char* name)
{
    u_int64_t libc_base = 0;
    u_int64_t func_addr = (u_int64_t)dlsym(RTLD_DEFAULT, name);

    FILE* maps = fopen("/proc/self/maps", "r");
    char line[512];
    while(maps && fgets(line, sizeof(line), maps))
    {
        if(strstr(line, "libc.so") && strstr(line, "r-xp"))
        {
            u_int64_t start;
            sscanf(line, "%lx", &start);
            libc_base = start;
            break;
        }
    }

    if(maps)
        fclose(maps);
    
    u_int64_t offset = func_addr - libc_base;

    //find where libc is loaded in that process
    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/maps", pid);
    u_int64_t remote_libc_base = 0;
    maps = fopen(path, "r");
    while(maps && fgets(line, sizeof(line), maps))
    {
        if(strstr(line, "libc.so") && strstr(line, "r-xp"))
        {
            sscanf(line, "%lx", &remote_libc_base);
            break;
        }
    }

    if(maps) 
        fclose(maps);
    
    if(libc_base == 0 || remote_libc_base == 0)
    {
        printf("[-] Could not find libc base.\n");
        return 0;
    }

    printf("[+] Local libc base: 0x%lx\n", libc_base);
    printf("[+] Remote libc base: 0x%lx\n", remote_libc_base);
    printf("[+] Local %s addr: 0x%ld\n", name, func_addr);

    u_int64_t remote_addr = remote_libc_base + offset;
    printf("[+] Remote %s addr: 0x%ld\n", name, remote_addr);

    return remote_addr;    
}

int main(int argc, char*argv[])
{
    if(argc < 2)
    {
        printf("Usage: %s <pid>\n", argv[0]);
        return 1;
    }

    pid_t targetPid = atoi(argv[1]);
    printf("Attach to PID: %d\n", targetPid);

    //Attach
    if(ptrace(PTRACE_ATTACH,targetPid, NULL, NULL) < 0)
    {
        printf("[-] Attach failed");
        return 1;
    }

    int status;
    waitpid(targetPid, &status, 0);
    if(!WIFSTOPPED(status))
    {
        printf("[-] Target did not stop\n");
        return 1;
    }
    // int signum = WSTOPSIG(status);
    printf("[+] Target stopped (signal %d)\n", WSTOPSIG(status));

    //Get regs
    struct user_regs_struct regs, saved_regs;
    struct iovec iov = {&regs, sizeof(regs)}; //vector thanh ghi: content and size
    if (ptrace(PTRACE_GETREGSET, targetPid, NT_PRSTATUS, &iov) < 0) {
        perror("[-] GETREGSET failed");
        ptrace(PTRACE_DETACH, targetPid, NULL, NULL);
        return 1;
    }
    memcpy(&saved_regs, &regs, sizeof(regs));
    printf("[*] Current RIP: 0x%llx\n", regs.rip);
    printf("[*] Current RSP: 0x%llx\n", regs.rsp);

    long original_code = ptrace(PTRACE_PEEKTEXT, targetPid,
                                (void*)regs.rip, NULL);
    printf("[*] Original code at RIP: 0x%lx\n", original_code);


    u_int64_t remote_getpid = get_addr(targetPid, "getpid");
    if (remote_getpid == 0) {
        ptrace(PTRACE_DETACH, targetPid, NULL, NULL);
        return 1;
    }

    //Inject shellcode: "call rax; int3"
    u_int64_t sc = 0x000000000000CCD0FFULL;
   ptrace(PTRACE_POKETEXT, targetPid, (void*)regs.rip, (void*)sc);

    //set RAX
    regs.rax = remote_getpid;
    struct iovec iov2 = {&regs, sizeof(regs)};
    ptrace(PTRACE_SETREGSET, targetPid, NT_PRSTATUS, &iov2);

    ptrace(PTRACE_CONT, targetPid, NULL, NULL);
    waitpid(targetPid, &status, 0);

    if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP) {
        // 8. Read result from RAX
        struct user_regs_struct result_regs;
        struct iovec iov3 = { &result_regs, sizeof(result_regs) };
        ptrace(PTRACE_GETREGSET, targetPid, NT_PRSTATUS, &iov3);
        printf("[+] getpid() returned: %lld\n", result_regs.rax);
        printf("[+] Expected PID:      %d\n", targetPid);
        printf("[+] Match: %s\n",
               (result_regs.rax == targetPid) ? "YES ✓" : "NO ✗");
    } else {
        printf("[-] Unexpected stop: signal %d\n", WSTOPSIG(status));
    }

    ptrace(PTRACE_POKETEXT, targetPid, (void*)saved_regs.rip,
           (void*)original_code);
    struct iovec iov4 = { &saved_regs, sizeof(saved_regs) };
    ptrace(PTRACE_SETREGSET, targetPid, NT_PRSTATUS, &iov4);
    printf("[*] Original code and registers restored\n");

    ptrace(PTRACE_DETACH, targetPid, NULL, NULL);
    printf("[*] Detached. Target continues running normally.\n");
    return 0;

}