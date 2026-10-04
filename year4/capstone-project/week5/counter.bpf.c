// counter.bpf.c
// Week 5 practice: minimal kprobe on vfs_read that counts calls per PID.
// This is the smallest possible "real" eBPF program — it exists purely to
// confirm the toolchain (clang -> BPF object -> libbpf skeleton -> load/attach
// -> bpftool inspect) works end-to-end before Week 6 adds filtering logic.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

// Hash map: key = PID (u32), value = number of vfs_read calls (u64).
// A hash map (instead of a single-counter array map) is barely more code
// and immediately useful: you can see *which* process is reading, which
// is exactly what you'll need in Week 6 to filter by PID/path.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} read_counts SEC(".maps");

// Attaches to the kernel's vfs_read() function entry.
// SEC("kprobe/vfs_read") tells libbpf which kernel symbol to hook;
// the function name itself can be anything.
SEC("kprobe/vfs_read")
int BPF_KPROBE(trace_vfs_read)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    __u64 *count = bpf_map_lookup_elem(&read_counts, &pid);
    if (count) {
        // Entry already exists for this PID — increment in place.
        __sync_fetch_and_add(count, 1);
    } else {
        // First time we've seen this PID — initialize to 1.
        __u64 init_val = 1;
        bpf_map_update_elem(&read_counts, &pid, &init_val, BPF_ANY);
    }

    return 0;
}