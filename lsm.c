//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} protected_pids SEC(".maps");

SEC("lsm/task_kill")
int BPF_PROG(task_kill_hook, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred)
{
    __u32 target_pid = 0;
    bpf_core_read(&target_pid, sizeof(target_pid), &p->pid);
    
    __u8 *protected = bpf_map_lookup_elem(&protected_pids, &target_pid);
    if (protected && *protected == 1) {
        return -1;
    }
    return 0;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(ptrace_access_hook, struct task_struct *child, unsigned int mode)
{
    __u32 target_pid = 0;
    bpf_core_read(&target_pid, sizeof(target_pid), &child->pid);
    
    __u8 *protected = bpf_map_lookup_elem(&protected_pids, &target_pid);
    if (protected && *protected == 1) {
        return -1;
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";