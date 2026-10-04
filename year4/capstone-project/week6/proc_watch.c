// proc_watch.c
// Userspace loader for proc_watch.bpf.c.
// Loads/attaches the kprobe, then polls the ring buffer and prints each
// {pid, path, size} event as it arrives.

#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "proc_watch.skel.h"

#define NAME_BUF_LEN 16

// Must match the kernel-side struct exactly — field order, types, and
// sizes all have to line up since this is a raw memory layout, not a
// serialized format.
struct event {
    __u32 pid;
    __u64 size;
    char name[NAME_BUF_LEN];
};

static volatile sig_atomic_t running = 1;

static void handle_sigint(int sig)
{
    running = 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

// Called by the ring buffer poller for every event the kernel submits.
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct event *e = data;
    printf("PID %-6u size=%-6llu name=%s\n",
           e->pid, (unsigned long long)e->size, e->name);
    return 0;
}

int main(void)
{
    struct proc_watch_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;

    libbpf_set_print(libbpf_print_fn);
    signal(SIGINT, handle_sigint);

    skel = proc_watch_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open/load BPF skeleton\n");
        return 1;
    }

    err = proc_watch_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF program: %d\n", err);
        proc_watch_bpf__destroy(skel);
        return 1;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        proc_watch_bpf__destroy(skel);
        return 1;
    }

    printf("Watching /proc/* reads via vfs_read. Press Ctrl-C to stop.\n");
    printf("Trigger some reads in another shell (e.g. `cat /proc/self/status`).\n\n");

    while (running) {
        // 100ms timeout so Ctrl-C (running=0) is noticed promptly instead
        // of blocking indefinitely inside the poll call.
        err = ring_buffer__poll(rb, 100 /* ms */);
        if (err == -EINTR)
            continue;
        if (err < 0) {
            fprintf(stderr, "ring_buffer__poll error: %d\n", err);
            break;
        }
    }

    printf("\nDetaching and exiting.\n");
    ring_buffer__free(rb);
    proc_watch_bpf__destroy(skel);
    return 0;
}