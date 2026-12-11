// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
// CO-RE eBPF monitor-only filesystem access-attempt & result collector for fswatch-agent.
// Always returns 0 from LSM hooks so OS discretionary/mandatory access control remains intact.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "fswatch_bpf_shared.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); // 4 MiB default ring buffer
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

struct inflight_key {
    __u64 pid_tgid;
    __u32 syscall_nr;
    __u32 pad;
};

struct inflight_val {
    __u64 correlation_id;
    __u32 op;
    __u32 flags;
    __u32 mode;
    __u32 pad;
    char path[FSWATCH_MAX_PATH];
    char new_path[FSWATCH_MAX_PATH];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct inflight_key);
    __type(value, struct inflight_val);
} inflight SEC(".maps");

static __always_inline void record_drop(void) {
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&dropped_events, &key);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
    }
}

static __always_inline void fill_task_meta(struct fswatch_bpf_event *ev) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->tgid = (__u32)(pid_tgid >> 32);
    ev->pid = (__u32)pid_tgid;
    ev->uid = (__u32)uid_gid;
    ev->gid = (__u32)(uid_gid >> 32);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    if (task) {
        ev->ppid = BPF_CORE_READ(task, real_parent, tgid);
        ev->proc_start_ns = BPF_CORE_READ(task, start_boottime);
        ev->euid = BPF_CORE_READ(task, cred, euid.val);
        ev->egid = BPF_CORE_READ(task, cred, egid.val);
        ev->loginuid = BPF_CORE_READ(task, loginuid.val);
        ev->sessionid = BPF_CORE_READ(task, sessionid);
    }
}

static __always_inline void emit_lsm_attempt(__u32 op, __u32 flags, __u32 mode, const struct dentry *dentry, const struct dentry *new_dentry) {
    struct fswatch_bpf_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        record_drop();
        return;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    fill_task_meta(ev);
    ev->correlation_id = ((__u64)ev->tgid << 32) ^ ev->timestamp_ns;
    ev->op = op;
    ev->phase = FSW_PHASE_ATTEMPT;
    ev->flags = flags;
    ev->mode = mode;

    if (dentry) {
        struct inode *ino = BPF_CORE_READ(dentry, d_inode);
        if (ino) {
            ev->inode = BPF_CORE_READ(ino, i_ino);
            ev->dev = BPF_CORE_READ(ino, i_sb, s_dev);
        }
        struct qstr dname = BPF_CORE_READ(dentry, d_name);
        if (dname.name) {
            bpf_probe_read_kernel_str(&ev->path, sizeof(ev->path), dname.name);
        }
    }
    if (new_dentry) {
        struct qstr ndname = BPF_CORE_READ(new_dentry, d_name);
        if (ndname.name) {
            bpf_probe_read_kernel_str(&ev->new_path, sizeof(ev->new_path), ndname.name);
        }
    }
    bpf_ringbuf_submit(ev, 0);
}

SEC("lsm/file_open")
int BPF_PROG(fswatch_lsm_file_open, struct file *file) {
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    __u32 flags = BPF_CORE_READ(file, f_flags);
    __u32 mode = BPF_CORE_READ(file, f_mode);
    emit_lsm_attempt(FSW_OP_FILE_OPEN, flags, mode, dentry, NULL);
    return 0; // strictly monitor-only
}

SEC("lsm/inode_permission")
int BPF_PROG(fswatch_lsm_inode_permission, struct inode *inode, int mask) {
    if (!inode) {
        return 0;
    }
    struct fswatch_bpf_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        record_drop();
        return 0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    fill_task_meta(ev);
    ev->correlation_id = ((__u64)ev->tgid << 32) ^ ev->timestamp_ns;
    ev->inode = BPF_CORE_READ(inode, i_ino);
    ev->dev = BPF_CORE_READ(inode, i_sb, s_dev);
    ev->mode = BPF_CORE_READ(inode, i_mode);
    ev->flags = (__u32)mask;
    // Distinguish directory listing (MAY_READ), directory traversal (MAY_EXEC on dir),
    // file execution (MAY_EXEC on file), write, and read permission attempts.
    if ((ev->mode & 0170000) == 0040000) {
        if (mask & 0x04) {
            ev->op = FSW_OP_DIR_LIST;
        } else if (mask & 0x01) {
            ev->op = FSW_OP_DIR_TRAVERSE;
        } else if (mask & 0x02) {
            ev->op = FSW_OP_FILE_WRITE;
        } else {
            ev->op = FSW_OP_DIR_LIST;
        }
    } else if (mask & 0x01) {
        ev->op = FSW_OP_FILE_EXECUTE;
    } else if (mask & 0x02) {
        ev->op = FSW_OP_FILE_WRITE;
    } else {
        ev->op = FSW_OP_FILE_READ;
    }
    ev->phase = FSW_PHASE_ATTEMPT;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(fswatch_lsm_path_unlink, const struct path *dir, struct dentry *dentry) {
    emit_lsm_attempt(FSW_OP_FILE_DELETE, 0, 0, dentry, NULL);
    return 0;
}

SEC("lsm/path_rmdir")
int BPF_PROG(fswatch_lsm_path_rmdir, const struct path *dir, struct dentry *dentry) {
    emit_lsm_attempt(FSW_OP_DIR_DELETE, 0, 0, dentry, NULL);
    return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(fswatch_lsm_path_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry) {
    emit_lsm_attempt(FSW_OP_FILE_RENAME, 0, 0, old_dentry, new_dentry);
    return 0;
}

SEC("lsm/path_mkdir")
int BPF_PROG(fswatch_lsm_path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode) {
    emit_lsm_attempt(FSW_OP_DIR_CREATE, 0, mode, dentry, NULL);
    return 0;
}

SEC("lsm/path_symlink")
int BPF_PROG(fswatch_lsm_path_symlink, const struct path *dir, struct dentry *dentry, const char *old_name) {
    emit_lsm_attempt(FSW_OP_SYMLINK_CREATE, 0, 0, dentry, NULL);
    return 0;
}

SEC("lsm/path_link")
int BPF_PROG(fswatch_lsm_path_link, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry) {
    emit_lsm_attempt(FSW_OP_HARDLINK_CREATE, 0, 0, old_dentry, new_dentry);
    return 0;
}

SEC("lsm/path_truncate")
int BPF_PROG(fswatch_lsm_path_truncate, const struct path *path) {
    struct dentry *dentry = BPF_CORE_READ(path, dentry);
    emit_lsm_attempt(FSW_OP_FILE_TRUNCATE, 0, 0, dentry, NULL);
    return 0;
}

SEC("lsm/inode_setattr")
int BPF_PROG(fswatch_lsm_inode_setattr, struct dentry *dentry, struct iattr *attr) {
    unsigned int valid = BPF_CORE_READ(attr, ia_valid);
    __u32 op = FSW_OP_PERM_CHANGE;
    if (valid & (1 << 1 | 1 << 2)) { // ATTR_UID | ATTR_GID
        op = FSW_OP_OWNER_CHANGE;
    }
    emit_lsm_attempt(op, valid, BPF_CORE_READ(attr, ia_mode), dentry, NULL);
    return 0;
}

SEC("lsm/inode_setxattr")
int BPF_PROG(fswatch_lsm_inode_setxattr, struct dentry *dentry, const char *name) {
    char xname[32] = {};
    if (name) {
        bpf_probe_read_kernel_str(xname, sizeof(xname), name);
    }
    __u32 op = FSW_OP_XATTR_CHANGE;
    // Detect POSIX ACL xattrs: "system.posix_acl_access" / "system.posix_acl_default"
    if (xname[0] == 's' && xname[7] == 'p' && xname[13] == 'a' && xname[14] == 'c' && xname[15] == 'l') {
        op = FSW_OP_ACL_CHANGE;
    }
    emit_lsm_attempt(op, 0, 0, dentry, NULL);
    return 0;
}

SEC("lsm/mmap_file")
int BPF_PROG(fswatch_lsm_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags) {
    // Observe writable shared mmap attempts (fanotify cannot observe subsequent msync page writes).
    if (!file || !(prot & 0x2) || !(flags & 0x1)) { // PROT_WRITE (0x2) & MAP_SHARED (0x1)
        return 0;
    }
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
    emit_lsm_attempt(FSW_OP_MMAP_WRITE, (__u32)prot, (__u32)flags, dentry, NULL);
    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(fswatch_lsm_bprm_check, struct linux_binprm *bprm) {
    struct file *f = BPF_CORE_READ(bprm, file);
    struct dentry *dentry = BPF_CORE_READ(f, f_path.dentry);
    emit_lsm_attempt(FSW_OP_FILE_EXECUTE, 0, 0, dentry, NULL);
    return 0;
}

// Syscall tracepoints capture user-space path strings and exact errno completion status.
SEC("tp/syscalls/sys_enter_openat")
int tp_enter_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct inflight_key key = {.pid_tgid = pid_tgid, .syscall_nr = 257};
    struct inflight_val val = {};
    val.correlation_id = pid_tgid ^ bpf_ktime_get_ns();
    val.op = FSW_OP_FILE_OPEN;
    val.flags = (__u32)ctx->args[2];
    val.mode = (__u32)ctx->args[3];
    const char *filename = (const char *)ctx->args[1];
    bpf_probe_read_user_str(&val.path, sizeof(val.path), filename);
    bpf_map_update_elem(&inflight, &key, &val, BPF_ANY);

    struct fswatch_bpf_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        record_drop();
        return 0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    fill_task_meta(ev);
    ev->correlation_id = val.correlation_id;
    ev->op = val.op;
    ev->phase = FSW_PHASE_ATTEMPT;
    ev->flags = val.flags;
    ev->mode = val.mode;
    __builtin_memcpy(ev->path, val.path, sizeof(ev->path));
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tp/syscalls/sys_exit_openat")
int tp_exit_openat(struct trace_event_raw_sys_exit *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct inflight_key key = {.pid_tgid = pid_tgid, .syscall_nr = 257};
    struct inflight_val *val = bpf_map_lookup_elem(&inflight, &key);
    if (!val) {
        return 0;
    }
    struct fswatch_bpf_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        record_drop();
        bpf_map_delete_elem(&inflight, &key);
        return 0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    fill_task_meta(ev);
    ev->correlation_id = val->correlation_id;
    ev->op = val->op;
    ev->phase = FSW_PHASE_RESULT;
    ev->flags = val->flags;
    ev->mode = val->mode;
    ev->ret_errno = (int)ctx->ret;
    __builtin_memcpy(ev->path, val->path, sizeof(ev->path));
    bpf_ringbuf_submit(ev, 0);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}
