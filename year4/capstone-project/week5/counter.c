// counter.c
// Userspace loader for counter.bpf.c.
// Loads the compiled BPF object via the auto-generated skeleton,
// attaches the kprobe, then polls the map and prints per-PID read counts
// every second until Ctrl-C.
//
// Build the skeleton header first:
//   bpftool gen skeleton counter.bpf.o > counter.skel.h
// Then compile this file against it.

#include <stdio.h>
#include<bpf/bpf.h>
#include <unistd.h>
#include <signal.h>
#include <bpf/libbpf.h>
#include "counter.skel.h"

static volatile sig_atomic_t running = 1;

static void handle_sigint(int sig)
{
    running = 0;
}

// Quiets down routine libbpf log noise; still prints warnings/errors.
static int libbpf_print_fn(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

int main(void)
{
    struct counter_bpf *skel;
    int err;

    libbpf_set_print(libbpf_print_fn);
    signal(SIGINT, handle_sigint);

    // Open, load, and verify the BPF program (this is where the kernel
    // verifier runs — if your BPF C has a bug the verifier rejects,
    // you'll see the error here).
    skel = counter_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open/load BPF skeleton\n");
        return 1;
    }

    // Attach the kprobe to the live kernel vfs_read() symbol.
    err = counter_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF program: %d\n", err);
        counter_bpf__destroy(skel);
        return 1;
    }

    printf("Attached to vfs_read. Press Ctrl-C to stop.\n");
    printf("Trigger some reads in another shell (e.g. `cat /etc/hostname`) to see counts.\n\n");

    int map_fd = bpf_map__fd(skel->maps.read_counts);

    while (running) {
        sleep(1);

        __u32 key = 0, next_key;
        __u64 value;
        int found = 0;

        // Walk every key currently in the hash map and print its count.
        while (bpf_map_get_next_key(map_fd, found ? &key : NULL, &next_key) == 0) {
            key = next_key;
            found = 1;
            if (bpf_map_lookup_elem(map_fd, &key, &value) == 0) {
                printf("PID %-6u vfs_read calls: %llu\n", key, (unsigned long long)value);
            }
        }
        if (found)
            printf("---\n");
    }

    printf("\nDetaching and exiting.\n");
    counter_bpf__destroy(skel);
    return 0;
}