#ifndef OBSIDIAN_ENFORCE_EVENT_H
#define OBSIDIAN_ENFORCE_EVENT_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define ENF_COMM_LEN 16
#define ENF_UUID_LEN 16

#define ENF_POLICY_VERSION 1

enum enf_event_type {
    ENF_EV_EXEC = 1,
    ENF_EV_FORK = 2,
    ENF_EV_EXIT = 3,
    ENF_EV_CONNECT = 4,
};

struct enf_ident {
    __u64 dev;
    __u64 ino;
    __u64 subvol_id;
    __u32 generation;
    __u32 mode;
    __u64 size;
    __u8 uuid[ENF_UUID_LEN];
    __u8 has_uuid;
    __u8 has_subvol;
    __u8 pad[6];
};

struct enf_policy {
    __u32 allow;
    __u32 mark;
    __u64 expiry_ns;
    __u32 generation;
    __u32 version;
    __u64 created_ns;
    __u8 pad[8];
};

struct enf_event {
    __u64 ts_ns;
    __u64 start_boottime;
    __u32 type;
    __u32 pid;
    __u32 tgid;
    __u32 flags;
    char comm[ENF_COMM_LEN];
    struct enf_ident ident;
    struct enf_ident stored;
    struct enf_ident mm;
    __u32 dst_addr;
    __u8 dst_addr6[16];
    __u16 dst_port;
    __u16 family;
    __u8 protocol;
    __u8 pad3[3];
    __s32 err;
    __u32 verdict;
    __u32 mark;
    __u32 pad2;
};

#endif
