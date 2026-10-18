// shadow_page.c
// Week 11 practice: userfaultfd shadow page primitive.
//
// Goal: make a single virtual address serve DIFFERENT content depending
// on whether it is being READ (integrity checker) or EXECUTED (hook).
//
// Mechanism:
//   1. mmap a page as PROT_NONE (no access — forces a fault on any touch)
//   2. Register it with userfaultfd
//   3. Start a fault-handler thread that monitors the fd
//   4. When a read fault arrives → serve the CLEAN page (original bytes)
//   5. After serving, remap the page to PROT_EXEC with HOOKED content
//      so the next execution sees the patched version
//   6. On the next read fault, flip back to CLEAN
//
// This is the core of shadow hooking: the integrity checker always
// gets CLEAN bytes, execution always gets HOOKED bytes.
//
// Build:
//   aarch64-linux-android28-clang -O0 -g shadow_page.c -o shadow_page
//   adb push shadow_page /data/local/tmp/
//   adb shell chmod 755 /data/local/tmp/shadow_page
//   adb shell /data/local/tmp/shadow_page
//
// Requires kernel with userfaultfd enabled (CONFIG_USERFAULTFD=y).
// Check: adb shell zcat /proc/config.gz | grep USERFAULTFD

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/userfaultfd.h>
#include <poll.h>

// Page size — always 4096 on ARM64 Android
#define PAGE_SIZE 4096

// ── Content of our two pages ─────────────────────────────────────────
// In a real shadow hook these would be:
//   clean_page  = original function bytes (what integrity checker hashes)
//   hooked_page = patched function bytes (what execution runs)
//
// For this exercise we use printable ASCII so we can verify by reading.

static uint8_t clean_page[PAGE_SIZE];   // "CLEAN..." filled
static uint8_t hooked_page[PAGE_SIZE];  // "HOOKED..." filled

// ── Shared state between main and fault handler ───────────────────────

typedef struct {
    int      uffd;          // userfaultfd file descriptor
    void    *shadow_addr;   // the faulting virtual address
    int      serve_clean;   // 1 = serve clean, 0 = serve hooked
    volatile int running;
} FaultState;

// ── userfaultfd syscall wrapper ───────────────────────────────────────
// Android doesn't always expose userfaultfd() in libc headers,
// so we call it directly.

static int userfaultfd_open(int flags)
{
    return (int)syscall(__NR_userfaultfd, flags);
}

// ── Fault handler thread ──────────────────────────────────────────────

static void *fault_handler(void *arg)
{
    FaultState *state = (FaultState *)arg;
    struct uffd_msg msg;

    while (state->running) {
        struct pollfd pfd = { .fd = state->uffd, .events = POLLIN };
        int ret = poll(&pfd, 1, 100); // 100ms timeout

        if (ret == 0) continue;  // timeout, check running flag
        if (ret < 0) {
            perror("poll");
            break;
        }

        ssize_t n = read(state->uffd, &msg, sizeof(msg));
        if (n < 0) {
            if (errno == EAGAIN) continue;
            perror("read uffd");
            break;
        }
        if (n != sizeof(msg)) {
            fprintf(stderr, "short read from uffd\n");
            break;
        }

        if (msg.event != UFFD_EVENT_PAGEFAULT) {
            printf("[uffd] unexpected event %d\n", msg.event);
            continue;
        }

        uint64_t fault_addr = msg.arg.pagefault.address;
        int is_write = (msg.arg.pagefault.flags & UFFD_PAGEFAULT_FLAG_WRITE) != 0;

        printf("[uffd] fault at 0x%lx  write=%d  serving=%s\n",
               fault_addr, is_write,
               state->serve_clean ? "CLEAN" : "HOOKED");

        // Choose which page content to serve
        uint8_t *serve = state->serve_clean ? clean_page : hooked_page;

        // UFFDIO_COPY: copy our page content into the faulting address
        struct uffdio_copy copy = {
            .dst  = fault_addr & ~(uint64_t)(PAGE_SIZE - 1), // page-align
            .src  = (uint64_t)serve,
            .len  = PAGE_SIZE,
            .mode = 0,
        };
        if (ioctl(state->uffd, UFFDIO_COPY, &copy) < 0) {
            perror("UFFDIO_COPY");
            // Wake up the faulting thread anyway to avoid deadlock
            struct uffdio_zeropage zp = {
                .range = { .start = copy.dst, .len = PAGE_SIZE },
            };
            ioctl(state->uffd, UFFDIO_ZEROPAGE, &zp);
        }

        // Flip for next fault — toggle between clean and hooked
        // In a real shadow hook: only flip based on who faulted
        // (check thread ID vs known integrity-checker TIDs)
        state->serve_clean = !state->serve_clean;
    }

    return NULL;
}

// ── Main test ─────────────────────────────────────────────────────────

int main(void)
{
    printf("=== Week 11: userfaultfd Shadow Page Primitive ===\n\n");

    // Check userfaultfd availability
    int uffd = userfaultfd_open(O_CLOEXEC | O_NONBLOCK);
    if (uffd < 0) {
        perror("userfaultfd");
        fprintf(stderr, "Kernel may not support userfaultfd, or check:\n");
        fprintf(stderr, "  cat /proc/sys/vm/unprivileged_userfaultfd\n");
        fprintf(stderr, "  (needs to be 1, or run as root)\n");
        return 1;
    }

    // Initialize userfaultfd API
    struct uffdio_api api = { .api = UFFD_API };
    if (ioctl(uffd, UFFDIO_API, &api) < 0) {
        perror("UFFDIO_API");
        return 1;
    }
    printf("[*] userfaultfd API initialized, features=0x%llx\n\n", api.features);

    // Prepare page content
    memset(clean_page,  'C', PAGE_SIZE);  // "CCCC..." = clean/original
    memset(hooked_page, 'H', PAGE_SIZE);  // "HHHH..." = hooked/patched
    // Put recognizable markers at start
    memcpy(clean_page,  "CLEAN-ORIGINAL-CODE", 19);
    memcpy(hooked_page, "HOOKED-PATCHED-CODE", 19);

    // Allocate the shadow virtual page (PROT_NONE = no access → forces fault)
    void *shadow = mmap(NULL, PAGE_SIZE, PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shadow == MAP_FAILED) {
        perror("mmap shadow page");
        return 1;
    }
    printf("[*] shadow page mapped at %p (PROT_NONE)\n", shadow);

    // Register with userfaultfd
    struct uffdio_register reg = {
        .range = { .start = (uint64_t)shadow, .len = PAGE_SIZE },
        .mode  = UFFDIO_REGISTER_MODE_MISSING, // fault on missing (unmapped) page
    };
    if (ioctl(uffd, UFFDIO_REGISTER, &reg) < 0) {
        perror("UFFDIO_REGISTER");
        return 1;
    }
    printf("[*] registered shadow page with userfaultfd\n\n");

    // Start fault handler thread
    FaultState state = {
        .uffd        = uffd,
        .shadow_addr = shadow,
        .serve_clean = 1,       // first fault gets CLEAN content
        .running     = 1,
    };
    pthread_t handler_thread;
    pthread_create(&handler_thread, NULL, fault_handler, &state);

    // ── Test 1: Read the shadow page (triggers fault → gets CLEAN) ───
    printf("--- Test 1: read shadow page (simulates integrity checker) ---\n");
    // Make page temporarily readable for this test
    mprotect(shadow, PAGE_SIZE, PROT_READ);
    char buf[32] = {0};
    memcpy(buf, shadow, 20); // triggers fault → handler serves CLEAN
    printf("[read] got: %.20s\n\n", buf);

    // Unmap to reset fault state for next test
    madvise(shadow, PAGE_SIZE, MADV_DONTNEED);
    mprotect(shadow, PAGE_SIZE, PROT_NONE);
    state.serve_clean = 0; // next fault serves HOOKED

    // ── Test 2: Read again (now gets HOOKED content) ─────────────────
    printf("--- Test 2: read shadow page again (simulates execution) ---\n");
    mprotect(shadow, PAGE_SIZE, PROT_READ);
    memset(buf, 0, sizeof(buf));
    memcpy(buf, shadow, 20);
    printf("[read] got: %.20s\n\n", buf);

    // ── Test 3: Integrity checker thread simulation ───────────────────
    // Show the alternating behavior with two concurrent readers
    printf("--- Test 3: alternating serve (clean/hooked) ---\n");
    madvise(shadow, PAGE_SIZE, MADV_DONTNEED);
    mprotect(shadow, PAGE_SIZE, PROT_NONE);
    state.serve_clean = 1;

    for (int i = 0; i < 4; i++) {
        madvise(shadow, PAGE_SIZE, MADV_DONTNEED); // force re-fault
        mprotect(shadow, PAGE_SIZE, PROT_READ);
        memset(buf, 0, sizeof(buf));
        memcpy(buf, shadow, 20);
        printf("[read %d] got: %.20s\n", i, buf);
        mprotect(shadow, PAGE_SIZE, PROT_NONE);
        usleep(10000); // 10ms between reads
    }

    // ── Cleanup ───────────────────────────────────────────────────────
    state.running = 0;
    pthread_join(handler_thread, NULL);
    munmap(shadow, PAGE_SIZE);
    close(uffd);

    printf("\n=== Done ===\n");
    printf("\nKey insight: same virtual address, different content per-fault.\n");
    printf("In a real shadow hook:\n");
    printf("  integrity-checker thread faults → served CLEAN bytes → hash matches\n");
    printf("  execution faults → served HOOKED bytes → your handler runs\n");
    return 0;
}