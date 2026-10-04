// proc_watch.bpf.c
// Week 6 (kprobe/kretprobe version): identify /proc "status"/"maps" reads
// by filename, and push {pid, name, size} events into a ring buffer.
//
// Why kprobe+kretprobe instead of fexit: fexit/fentry register via the
// kernel's ftrace "direct call" mechanism, which requires
// CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS to actually be enabled (not
// just architecturally supported) — on this device that registration
// consistently fails with EBUSY regardless of which function is
// targeted, which points to that feature not being compiled in on this
// kernel build. Kprobes use a different, older mechanism (breakpoint
// traps via int3), which you already confirmed works cleanly in Week 5.
//
// The tradeoff: a kprobe alone only sees arguments at function entry,
// not the return value. So we use TWO probes — one at entry, one at
// return — coordinating through a small per-PID hash map:
//   kprobe   (entry):  resolve + stash the dentry name for this PID/TID
//   kretprobe (exit):  look up the stashed name, now ALSO have the real
//                       return value, build + submit the event
// This is the standard pattern real tools (e.g. opensnoop) use whenever
// they need both "what was requested" and "what actually happened".

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define NAME_BUF_LEN 16

struct event {
    __u32 pid;
    __u64 size;        // actual bytes read (vfs_read's real return value)
    char name[NAME_BUF_LEN];
};

// Final output, consumed by userspace.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Scratch state passed from the entry probe to the return probe, keyed
// by the calling thread's pid_tgid (unique per in-flight syscall on that
// thread — good enough since a single thread can't be inside two
// overlapping vfs_read calls at once).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);               // pid_tgid
    __type(value, char[NAME_BUF_LEN]); // dentry filename, stashed at entry
} inflight SEC(".maps");

SEC("kprobe/vfs_read")
int BPF_KPROBE(trace_vfs_read_entry, struct file *file, char *buf, size_t count, loff_t *pos)
{
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);

    char name_buf[NAME_BUF_LEN];
    long name_len = bpf_probe_read_kernel_str(name_buf, sizeof(name_buf), name_ptr);
    if (name_len < 0)
        return 0;

    int is_target = (__builtin_memcmp(name_buf, "status", 7) == 0) ||
                     (__builtin_memcmp(name_buf, "maps", 5) == 0);
    if (!is_target)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&inflight, &pid_tgid, name_buf, BPF_ANY);
    return 0;
}

SEC("kretprobe/vfs_read")
int BPF_KRETPROBE(trace_vfs_read_exit, ssize_t ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    char *name_buf = bpf_map_lookup_elem(&inflight, &pid_tgid);
    if (!name_buf)
        return 0; // no matching entry probe fired (wasn't a target file)

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    e->pid = pid_tgid >> 32;
    e->size = ret > 0 ? ret : 0;
    __builtin_memcpy(e->name, name_buf, sizeof(e->name));

    bpf_ringbuf_submit(e, 0);
    bpf_map_delete_elem(&inflight, &pid_tgid);
    return 0;
}