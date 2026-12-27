#ifndef OBSIDIAN_ID_EVENT_H
#define OBSIDIAN_ID_EVENT_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define ID_COMM_LEN 16
#define ID_UUID_LEN 16

enum id_event_type {
    ID_EV_EXEC = 1,
    ID_EV_FORK = 2,
    ID_EV_EXIT = 3,
    ID_EV_CONNECT = 4,
    ID_EV_LSM_BPRM = 5,
    ID_EV_FORK_RAW = 6,
};

/* Event flags. */
#define ID_F_BPRM_PRESENT      (1u << 0)
#define ID_F_MM_PRESENT        (1u << 1)
#define ID_F_STORED_MAP        (1u << 2)
#define ID_F_BPRM_MATCH_MM     (1u << 3)
#define ID_F_STORED_MATCH_MM   (1u << 4)
#define ID_F_TASK_STORAGE      (1u << 5)
#define ID_F_PID_ONLY          (1u << 6)
#define ID_F_PID_ONLY_MATCH_MM (1u << 7)
#define ID_F_INODE_STORAGE     (1u << 8)
#define ID_F_INODE_EXISTING    (1u << 9)
#define ID_F_UUID_PRESENT      (1u << 10)
#define ID_F_LSM               (1u << 11)
#define ID_F_BPRM_MATCH_STORED (1u << 12)
#define ID_F_TASK_STORAGE_MATCH_MM (1u << 13)
#define ID_F_SUBVOL_PRESENT    (1u << 14)

struct id_ident {
    __u64 dev;
    __u64 ino;
    __u64 subvol_id;
    __u32 generation;
    __u32 mode;
    __u64 size;
    __u8 uuid[ID_UUID_LEN];
    __u8 has_uuid;
    __u8 has_subvol;
    __u8 pad[6];
};

struct id_event {
    __u64 ts_ns;
    __u64 start_boottime;
    __u32 type;
    __u32 pid;
    __u32 tgid;
    __u32 flags;
    char comm[ID_COMM_LEN];
    struct id_ident bprm;
    struct id_ident mm;
    struct id_ident stored;
    struct id_ident task_stored;
    struct id_ident pid_only;
    __u32 dst_addr;
    __u16 dst_port;
    __u16 family;
    __u32 extra;       /* inode-storage previous count at exec */
    __s32 err;
    __u32 pad2;
};

#endif
