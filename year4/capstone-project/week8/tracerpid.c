// tracerpid.c
// Userspace loader for tracerpid.bpf.c.

#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "tracerpid.skel.h"

struct event {
    __u32 pid;
    __u32 tracer_pid;
    __u32 digits_off;
    __u32 digits_len;
};

static volatile sig_atomic_t running = 1;
static void handle_sigint(int sig) { running = 0; }

static int libbpf_print_fn(enum libbpf_print_level level,
                            const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct event *e = data;
    printf("PID %-6u status read — TracerPid=%-6u at buf_offset=%-4u"
           " digits_len=%u\n",
           e->pid, e->tracer_pid, e->digits_off, e->digits_len);
    return 0;
}

int main(void)
{
    struct tracerpid_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;

    libbpf_set_print(libbpf_print_fn);
    signal(SIGINT, handle_sigint);

    skel = tracerpid_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open/load BPF skeleton\n");
        return 1;
    }

    err = tracerpid_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach: %d (errno=%d)\n", err, errno);
        tracerpid_bpf__destroy(skel);
        return 1;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
                          handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        tracerpid_bpf__destroy(skel);
        return 1;
    }

    printf("tracerpid running (ENABLE_WRITE=%d).\n", 0);
    printf("Stage 2: detect only — no spoofing yet.\n");
    printf("Trigger: attach strace/gdb to a process, then read its status.\n\n");

    while (running) {
        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR)
            continue;
        if (err < 0) {
            fprintf(stderr, "ring_buffer__poll: %d\n", err);
            break;
        }
    }

    printf("\nDetaching.\n");
    ring_buffer__free(rb);
    tracerpid_bpf__destroy(skel);
    return 0;
}