// tracerpid.bpf.c
// Week 8: spoof TracerPid to 0 in /proc/[pid]/status reads, in-kernel,
// before the buffer reaches userspace.
//
// This is the second of Month 2's two practical goals. Week 7 hid
// injected library mappings from /proc/[pid]/maps. Week 8 hides the
// ptrace attachment from /proc/[pid]/status — specifically the
// "TracerPid:\t<pid>\n" line that RASP libraries use to detect debuggers.
//
// Architecture: same kprobe/kretprobe + bpf_loop() pattern as Week 7,
// now targeting the "status" filename instead of "maps", and doing a
// digit-replacement rather than a whole-line blank.
//
// Why digit-replacement, not line-blanking:
//   The caller gets exactly `ret` bytes back — the total byte count
//   cannot change. So we find "TracerPid:\t<digits>\n", overwrite just
//   the digit portion with "0" followed by spaces to maintain the
//   original byte count, and write that back with bpf_probe_write_user().
//   This produces a valid, parseable status file from the caller's
//   perspective — the line still exists, just reports 0.
//
// ENABLE_WRITE 0 = detect + log only (Stage 2 — confirm detection first)
// ENABLE_WRITE 1 = actually spoof  (Stage 3)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define NAME_BUF_LEN    16
#define SCAN_CAP        4096    // power of 2, status is typically <2KB
#define LINE_SCAN_MAX   32      // TracerPid line is always short
#define DIGITS_MAX      16     // max digits in a PID string

// "TracerPid:\t" — the fixed prefix we search for.
// 11 bytes, always this exact string in any Linux kernel.
static const char TRACER_PREFIX[] = "TracerPid:\t";
#define PREFIX_LEN (sizeof(TRACER_PREFIX) - 1) // 11

#define ENABLE_WRITE 1

// ── Maps ─────────────────────────────────────────────────────────────

struct event {
    __u32 pid;           // PID of the process reading its own status
    __u32 tracer_pid;    // the TracerPid value we found (before spoofing)
    __u32 digits_off;    // byte offset of the digits within the buffer
    __u32 digits_len;    // how many digit bytes were overwritten
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct inflight_info {
    char  name[NAME_BUF_LEN];
    __u64 buf;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key,   __u64);
    __type(value, struct inflight_info);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, char[SCAN_CAP]);
} scratch SEC(".maps");

// ── bpf_loop() callbacks ─────────────────────────────────────────────

// 1. Find "TracerPid:\t" prefix in the buffer.
struct prefix_search_ctx {
    char  *buf;
    __u32  to_scan;
    __u32  match_off;   // offset of 'T' in "TracerPid:\t"
    __u8   found;
};

static long prefix_search_cb(__u32 i, void *ctx_ptr)
{
    struct prefix_search_ctx *ctx = ctx_ptr;
    if (ctx->found)
        return 1;

    // Two separate bounds proofs the verifier needs:
    // (a) i is within the runtime content (to_scan)
    // (b) i + PREFIX_LEN - 1 is within the static map buffer (SCAN_CAP)
    // Without both, buf[i + k] for k up to PREFIX_LEN-1 can appear to
    // go out of bounds even when SCAN_CAP is the map's value size.
    if (i + PREFIX_LEN > ctx->to_scan)
        return 1;

    // Clamp i to SCAN_CAP - PREFIX_LEN before the pointer add.
    // This is the key: the verifier tracks i's umax through arithmetic,
    // but only if we prove it BEFORE doing the add, not after.
    __u32 safe_i = i & (SCAN_CAP - 1);
    if (safe_i + PREFIX_LEN > SCAN_CAP)
        return 1;

    char *p = ctx->buf + safe_i;
    if (__builtin_memcmp(p, TRACER_PREFIX, PREFIX_LEN) == 0) {
        ctx->match_off = safe_i;
        ctx->found = 1;
        return 1;
    }
    return 0;
}

// 2. Count digit bytes after the prefix (up to '\n' or DIGITS_MAX).
//    Also decode the actual TracerPid value for the event log.
struct digits_ctx {
    char  *buf;
    __u32  digits_start; // first byte after "TracerPid:\t"
    __u32  to_scan;
    __u32  digits_len;   // how many digit bytes follow the prefix
    __u32  tracer_val;   // decoded TracerPid integer value
    __u8   done;
};

static long digits_cb(__u32 i, void *ctx_ptr)
{
    struct digits_ctx *ctx = ctx_ptr;
    if (ctx->done)
        return 1;

    __u32 idx = ctx->digits_start + i;
    if (idx >= ctx->to_scan)
        return 1;
    // Clamp idx to map boundary before use as a pointer offset.
    idx &= (SCAN_CAP - 1);

    char c = ctx->buf[idx];
    if (c == '\n' || c == '\0') {
        ctx->done = 1;
        return 1;
    }
    if (c >= '0' && c <= '9') {
        ctx->digits_len = i + 1;
        ctx->tracer_val = ctx->tracer_val * 10 + (c - '0');
        return 0;
    }
    ctx->done = 1;
    return 1;
}

// 3. Overwrite digit bytes with '0' + spaces (same total length).
struct overwrite_ctx {
    char  *buf;
    __u32  digits_start;
    __u32  digits_len;
};

static long overwrite_cb(__u32 i, void *ctx_ptr)
{
    struct overwrite_ctx *ctx = ctx_ptr;
    if (i >= ctx->digits_len)
        return 1;
    __u32 idx = (ctx->digits_start + i) & (SCAN_CAP - 1);
    // First byte becomes '0', rest become spaces — preserves byte count.
    ctx->buf[idx] = (i == 0) ? '0' : ' ';
    return 0;
}

// ── Entry probe ───────────────────────────────────────────────────────

SEC("kprobe/vfs_read")
int BPF_KPROBE(trace_vfs_read_entry, struct file *file, char *buf,
               size_t count, loff_t *pos)
{
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    const unsigned char *name_ptr = BPF_CORE_READ(dentry, d_name.name);

    char name_buf[NAME_BUF_LEN];
    long name_len = bpf_probe_read_kernel_str(name_buf, sizeof(name_buf),
                                               name_ptr);
    if (name_len < 0)
        return 0;

    bpf_printk("entry probe: filename=%s\n", name_buf);  // add this

    // Only intercept "status" reads.
    if (__builtin_memcmp(name_buf, "status", 6) != 0)
        return 0;

    struct inflight_info info = {};
    __builtin_memcpy(info.name, name_buf, sizeof(info.name));
    info.buf = (__u64)(long)buf;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&inflight, &pid_tgid, &info, BPF_ANY);
    return 0;
}

// ── Exit probe: find TracerPid, spoof to 0 ───────────────────────────

SEC("kretprobe/vfs_read")
int BPF_KRETPROBE(trace_vfs_read_exit, ssize_t ret)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    struct inflight_info *info = bpf_map_lookup_elem(&inflight, &pid_tgid);
    if (!info)
        return 0;

    if (ret <= 0) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    __u32 zero = 0;
    char *buf = bpf_map_lookup_elem(&scratch, &zero);
    if (!buf) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    // AND-mask: unconditionally proves to_scan <= SCAN_CAP-1 to the
    // verifier, with no branch to lose track of. Same fix as Week 7.
    __u32 to_scan = ((__u32)ret) & (SCAN_CAP - 1);
    if (to_scan == 0) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    if (bpf_probe_read_user(buf, to_scan,
                             (void *)(long)info->buf) < 0) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    // 1. Find "TracerPid:\t" prefix.
    struct prefix_search_ctx pctx = {
        .buf      = buf,
        .to_scan  = to_scan,
        .match_off = 0,
        .found    = 0,
    };
    bpf_loop(SCAN_CAP, prefix_search_cb, &pctx, 0);

    if (!pctx.found) {
        // No TracerPid line in this chunk — normal for the trailing
        // reads that return 0 bytes, or a mid-file chunk that doesn't
        // contain this line. Not an error.
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    __u32 digits_start = pctx.match_off + PREFIX_LEN;
    if (digits_start >= to_scan) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    // 2. Count and decode the digits after the prefix.
    struct digits_ctx dctx = {
        .buf          = buf,
        .digits_start = digits_start,
        .to_scan      = to_scan,
        .digits_len   = 0,
        .tracer_val   = 0,
        .done         = 0,
    };
    bpf_loop(DIGITS_MAX, digits_cb, &dctx, 0);

    // If TracerPid is already 0, nothing to do.
    if (dctx.tracer_val == 0 || dctx.digits_len == 0) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

#if ENABLE_WRITE
    // Only spoof if TracerPid is actually non-zero
    if (dctx.tracer_val == 0 || dctx.digits_len == 0) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    // Mask digits_len — verifier needs unconditional proof it's bounded
    __u32 write_len = dctx.digits_len & (DIGITS_MAX - 1);
    if (write_len == 0 || write_len > DIGITS_MAX) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    if (write_len > DIGITS_MAX) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    __u32 safe_digits_start = digits_start & (SCAN_CAP - 1);

    __u32 final_len = write_len & (DIGITS_MAX - 1);
    if (final_len == 0) {
        bpf_map_delete_elem(&inflight, &pid_tgid);
        return 0;
    }

    char zero_buf[7] = {'0', ' ', ' ', ' ', ' ', ' ', ' '};
    bpf_probe_write_user(
        (void *)(long)(info->buf + safe_digits_start),
        zero_buf,
        7);  // compile-time constant — verifier has no ambiguity
#endif

    // 5. Report to userspace for verification.
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (e) {
        e->pid        = (__u32)(pid_tgid >> 32);
        e->tracer_pid = dctx.tracer_val;
        e->digits_off = digits_start;
        e->digits_len = dctx.digits_len;
        bpf_ringbuf_submit(e, 0);
    }

    bpf_map_delete_elem(&inflight, &pid_tgid);
    return 0;
}