// payload.c — library injected into Zygote child processes
// Compiled with Android NDK, embedded into zygote_inject binary
// Constructor runs automatically when library is dlopen'd

#include <stdio.h>
#include <unistd.h>

__attribute__((constructor))
void init() {
    pid_t pid = getpid();

    // Method 1: stdout with explicit flush
    // printf("\n[PAYLOAD] ══════════════════════════════\n");
    printf("[PAYLOAD] HELLO FROM INJECTED LIBRARY!\n");
    printf("[PAYLOAD] Running in PID: %d\n", pid);
    printf("[PAYLOAD] Loaded from RAM via memfd — no disk file!\n");
    // printf("[PAYLOAD] ══════════════════════════════\n\n");
    fflush(stdout);

    // Method 2: write proof file (most reliable)
    char path[64];
    snprintf(path, sizeof(path),
             "/data/local/tmp/injected_%d.txt", pid);
    FILE* f = fopen(path, "w");
    if (f) {
        fprintf(f, "INJECTION SUCCESSFUL\n");
        fprintf(f, "PID: %d\n", pid);
        fprintf(f, "Library loaded from RAM (memfd)\n");
        fprintf(f, "No disk .so file was created\n");
        fclose(f);
    }
}