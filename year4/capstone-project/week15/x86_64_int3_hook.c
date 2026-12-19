/*
 * x86_64 INT3-based hook — a REAL, working install mechanism (unlike the
 * placeholder in ssl_hook.c), specifically for your x86_64 emulator
 * validation builds. The ARM64 path remains separate Month 3 work.
 *
 * HOW IT WORKS
 *   1. Save the target function's first byte.
 *   2. mprotect the page RWX, write 0xCC (INT3) over that first byte.
 *   3. When the CPU executes that byte, it traps — delivers SIGTRAP to
 *      THIS process (no ptrace/external debugger needed; this works via
 *      a normal in-process signal handler).
 *   4. Our SIGTRAP handler fires. At this exact moment, the function's
 *      arguments are STILL sitting in the original argument registers
 *      (per the System V x86_64 calling convention) exactly as the
 *      caller set them, because we trapped before the function's own
 *      prologue ran. We read them straight out of the signal's ucontext
 *      — no need to call through to a trampoline to see them.
 *   5. We restore the original byte, rewind RIP back to the function
 *      start, and return — execution resumes normally as if nothing
 *      happened.
 *
 * KNOWN LIMITATION — READ THIS BEFORE RELYING ON IT
 *   This is a ONE-SHOT hook: after step 5, the breakpoint is gone, so a
 *   SECOND call to the same function won't trap again. A production
 *   version needs to re-arm the breakpoint after single-stepping past the
 *   restored instruction (enable EFLAGS.TF, catch the resulting SIGTRAP
 *   once more, re-write 0xCC, continue) — that re-arming logic is NOT
 *   implemented here. For validating "can I intercept and correctly read
 *   arguments at a real function entry," one-shot is enough; for an actual
 *   benchmark run against many calls, this needs that extra step added.
 *
 * BUILD (as part of the same compile command as ssl_hook.c)
 *   x86_64-linux-android29-clang -shared -fPIC -o libssl_hook_x86_64.so \
 *       ssl_hook.c ssl_hook_week16.c x86_64_int3_hook.c -llog -ldl
 */

#if defined(__x86_64__)

#define _GNU_SOURCE
#include <stdio.h>
#include <signal.h>
#include <ucontext.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <android/log.h>

#define LOG_TAG "AetherScope-INT3"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#define MAX_HOOKS 16

typedef void (*int3_callback_t)(ucontext_t *uctx);

typedef struct {
    void *addr;
    unsigned char original_byte;
    int3_callback_t callback;
    int installed;
} int3_hook_entry_t;

static int3_hook_entry_t g_hooks[MAX_HOOKS];
static int g_hook_count = 0;
static struct sigaction g_old_sigtrap_action;
static int g_handler_installed = 0;

/* ------------------------------------------------------------------ */
static void sigtrap_handler(int sig, siginfo_t *info, void *ucontext_raw) {
    ucontext_t *uctx = (ucontext_t *)ucontext_raw;

    /* INT3 advances RIP past itself (RIP+1), so the trap address is RIP-1 */
    void *trap_addr = (void *)(uctx->uc_mcontext.gregs[REG_RIP] - 1);

    for (int i = 0; i < g_hook_count; i++) {
        if (g_hooks[i].addr == trap_addr && g_hooks[i].installed) {
            /* Rewind RIP to the real function start BEFORE calling the
             * callback, so the callback sees a consistent register state
             * matching "we are at function entry." */
            uctx->uc_mcontext.gregs[REG_RIP] = (long long)trap_addr;

            /* Run the extraction logic */
            g_hooks[i].callback(uctx);

            /* Restore the original byte — one-shot, per the limitation
             * documented above. Execution resumes normally from here. */
            unsigned char *addr_u8 = (unsigned char *)g_hooks[i].addr;
            long page_size = sysconf(_SC_PAGESIZE);
            void *page_start = (void *)((long)addr_u8 & ~(page_size - 1));
            mprotect(page_start, page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
            *addr_u8 = g_hooks[i].original_byte;
            g_hooks[i].installed = 0;

            LOGI("hook at %p fired once and was restored (one-shot — see "
                 "file header for re-arm limitation)", trap_addr);
            return;
        }
    }

    /* Not one of ours — chain to whatever handler was there before,
     * so we don't swallow unrelated SIGTRAPs (e.g. a real debugger). */
    LOGE("SIGTRAP at unrecognized address %p — chaining to previous handler",
         trap_addr);
    if (g_old_sigtrap_action.sa_sigaction) {
        g_old_sigtrap_action.sa_sigaction(sig, info, ucontext_raw);
    }
}

static void ensure_handler_installed(void) {
    if (g_handler_installed) return;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigtrap_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);

    if (sigaction(SIGTRAP, &sa, &g_old_sigtrap_action) != 0) {
        LOGE("sigaction(SIGTRAP) failed");
        return;
    }
    g_handler_installed = 1;
    LOGI("SIGTRAP handler installed");
}

/* ------------------------------------------------------------------ */
/* Public API — call this instead of the placeholder install_hook() in
 * ssl_hook.c when building for x86_64. */
int install_hook_x86_64(void *target_addr, int3_callback_t callback) {
    ensure_handler_installed();

    if (g_hook_count >= MAX_HOOKS) {
        LOGE("MAX_HOOKS reached — increase the array size");
        return -1;
    }

    long page_size = sysconf(_SC_PAGESIZE);
    void *page_start = (void *)((long)target_addr & ~(page_size - 1));
    if (mprotect(page_start, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGE("mprotect failed for %p", target_addr);
        return -1;
    }

    unsigned char *addr_u8 = (unsigned char *)target_addr;
    int3_hook_entry_t *entry = &g_hooks[g_hook_count++];
    entry->addr = target_addr;
    entry->original_byte = *addr_u8;
    entry->callback = callback;
    entry->installed = 1;

    *addr_u8 = 0xCC; /* INT3 */

    LOGI("INT3 hook installed at %p (original byte was 0x%02x)",
         target_addr, entry->original_byte);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Example callbacks — read args straight from the ucontext's saved
 * registers, per System V x86_64 calling convention:
 *   arg0=RDI  arg1=RSI  arg2=RDX  arg3=RCX  arg4=R8  arg5=R9
 */
void int3_cb_evp_encryptinit(ucontext_t *uctx) {
    unsigned char *key = (unsigned char *)uctx->uc_mcontext.gregs[REG_RCX]; /* arg3 */
    unsigned char *iv  = (unsigned char *)uctx->uc_mcontext.gregs[REG_R8];  /* arg4 */

    LOGI("[EVP_EncryptInit_ex via INT3] key_ptr=%p iv_ptr=%p", key, iv);
    if (key) {
        char hex[65] = {0};
        for (int i = 0; i < 32; i++) snprintf(hex + i*2, 3, "%02x", key[i]);
        LOGI("  key: %s", hex);
    }
    if (iv) {
        char hex[25] = {0};
        for (int i = 0; i < 12; i++) snprintf(hex + i*2, 3, "%02x", iv[i]);
        LOGI("  iv : %s", hex);
    }
    /* TODO: feed into the same session correlation table as
     * ssl_hook_week16.c if you want this path to join with the tag
     * captured from EVP_CIPHER_CTX_ctrl, rather than just logging. */
}

#endif /* __x86_64__ */