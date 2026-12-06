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

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u8);
} protected_inodes SEC(".maps");

static __always_inline int is_protected(struct dentry *dentry)
{
    if (!dentry)
        return 0;

    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (!inode)
        return 0;

    __u64 ino = BPF_CORE_READ(inode, i_ino);
    __u8 *p = bpf_map_lookup_elem(&protected_inodes, &ino);
    return p && *p == 1;
}

SEC("lsm/task_kill")
int BPF_PROG(task_kill_hook, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred)
{
    if (sig != 9) {
        return 0;
    }

    __u32 target_pid = 0;
    bpf_core_read(&target_pid, sizeof(target_pid), &p->tgid);

    __u8 *protected = bpf_map_lookup_elem(&protected_pids, &target_pid);
    if (protected && *protected == 1) {
        return -1; //eperm
    }
    return 0;
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(ptrace_access_hook, struct task_struct *child, unsigned int mode)
{
    __u32 target_pid = 0;
    bpf_core_read(&target_pid, sizeof(target_pid), &child->tgid);

    __u8 *protected = bpf_map_lookup_elem(&protected_pids, &target_pid);
    if (protected && *protected == 1) {
        return -1; //eperm
    }
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(file_open_hook, struct file *file)
{
    __u64 ino = BPF_CORE_READ(file, f_inode, i_ino);
    __u8 *p = bpf_map_lookup_elem(&protected_inodes, &ino);

    if (p && *p == 1) {
        __u32 flags = BPF_CORE_READ(file, f_flags);
        if (flags & (0x1 | 0x2 | 0x200)) { 
            return -1; //eperm
        }
    }
    return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(inode_unlink_hook, struct inode *dir, struct dentry *dentry)
{
    return is_protected(dentry) ? -1 : 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(inode_rename_hook, struct inode *old_dir, struct dentry *old_dentry,
             struct inode *new_dir, struct dentry *new_dentry)
{
    return (is_protected(old_dentry) || is_protected(new_dentry)) ? -1 : 0;
}

SEC("lsm/inode_setattr")
int BPF_PROG(inode_setattr_hook, struct mnt_idmap *idmap, struct dentry *dentry,
             struct iattr *attr)
{
    return is_protected(dentry) ? -1 : 0;
}

char LICENSE[] SEC("license") = "GPL";
