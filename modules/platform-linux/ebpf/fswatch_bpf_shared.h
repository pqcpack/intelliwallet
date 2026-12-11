#ifndef FSWATCH_BPF_SHARED_H
#define FSWATCH_BPF_SHARED_H

#define FSWATCH_MAX_PATH 256
#define FSWATCH_MAX_COMM 16

enum fswatch_op_code {
    FSW_OP_FILE_OPEN = 1,
    FSW_OP_FILE_CREATE = 2,
    FSW_OP_DIR_CREATE = 3,
    FSW_OP_FILE_DELETE = 4,
    FSW_OP_DIR_DELETE = 5,
    FSW_OP_FILE_RENAME = 6,
    FSW_OP_FILE_TRUNCATE = 7,
    FSW_OP_DIR_LIST = 8,
    FSW_OP_FILE_EXECUTE = 9,
    FSW_OP_PERM_CHANGE = 10,
    FSW_OP_OWNER_CHANGE = 11,
    FSW_OP_XATTR_CHANGE = 12,
    FSW_OP_SYMLINK_CREATE = 13,
    FSW_OP_HARDLINK_CREATE = 14,
    FSW_OP_FILE_WRITE = 15,
    FSW_OP_FILE_READ = 16,
    FSW_OP_DIR_TRAVERSE = 17,
    FSW_OP_ACL_CHANGE = 18,
    FSW_OP_FILE_MOVE = 19,
    FSW_OP_MMAP_WRITE = 20
};

enum fswatch_phase {
    FSW_PHASE_ATTEMPT = 1,
    FSW_PHASE_RESULT = 2
};

struct fswatch_bpf_event {
    unsigned long long timestamp_ns;
    unsigned long long correlation_id;
    unsigned long long proc_start_ns;
    unsigned long long inode;
    unsigned long long dev;
    unsigned int pid;
    unsigned int tgid;
    unsigned int ppid;
    unsigned int uid;
    unsigned int gid;
    unsigned int euid;
    unsigned int egid;
    unsigned int loginuid;
    unsigned int sessionid;
    unsigned int op;
    unsigned int phase;
    unsigned int flags;
    unsigned int mode;
    int ret_errno;
    unsigned int reserved;
    char comm[FSWATCH_MAX_COMM];
    char path[FSWATCH_MAX_PATH];
    char new_path[FSWATCH_MAX_PATH];
    unsigned int tail_pad;
};

#endif
