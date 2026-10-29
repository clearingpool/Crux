//go:build ignore


#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define PATH_LEN 128


struct event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    char filename[PATH_LEN];
    __u64 timestamp;
};

struct event *unused_event __attribute__((unused));
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")

int trace_execve_enter(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;

    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    e->ppid = 0;
    const char *filename = (const char *)ctx->args[0];

    bpf_probe_read_user_str(&e->filename, sizeof(e->filename), filename);

    e->timestamp = bpf_ktime_get_ns();
    bpf_ringbuf_submit(e, 0);
    return 0;
}
char LICENSE[] SEC("license") = "GPL";