#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "maps_filter.skel.h"

struct event {
    __u32 pid;
    __u32 offset;
    __u32 length;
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
    printf("PID %-6u matched at offset=%-5u length=%-4u"
           " — in-kernel redaction %s\n",
           e->pid, e->offset, e->length,
#if 1
           "(ENABLE_WRITE=0, detect-only mode)"
#else
           "applied via bpf_probe_write_user()"
#endif
    );
    return 0;
}

int main(void)
{
    struct maps_filter_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;

    libbpf_set_print(libbpf_print_fn);
    signal(SIGINT, handle_sigint);

    skel = maps_filter_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open/load BPF skeleton\n");
        return 1;
    }

    err = maps_filter_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach: %d\n", err);
        maps_filter_bpf__destroy(skel);
        return 1;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
                          handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        maps_filter_bpf__destroy(skel);
        return 1;
    }

    printf("maps_filter running. Target: jit_payload\n");
    printf("ENABLE_WRITE=0 — detection only, no redaction yet.\n");
    printf("Flip ENABLE_WRITE to 1 in .bpf.c and rebuild for Stage 3.\n\n");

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
    maps_filter_bpf__destroy(skel);
    return 0;
}