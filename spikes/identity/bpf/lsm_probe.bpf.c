// SPDX-License-Identifier: GPL-2.0
/*
 * BPF LSM executable observation and inode-storage experiment.
 * Observation only; returns 0 (allow) from bprm_check_security.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "id_event.h"

struct inode_store_val {
    __u64 count;
    __u64 last_pid;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} lsm_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_INODE_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct inode_store_val);
} lsm_inode_ident SEC(".maps");

static __always_inline void read_file_ident(struct file *f,
                                            struct id_ident *out,
                                            int *ok)
{
    struct inode *inode;
    struct super_block *sb;

    if (!f)
        return;
    inode = BPF_CORE_READ(f, f_inode);
    if (!inode)
        return;
    out->ino = BPF_CORE_READ(inode, i_ino);
    out->generation = BPF_CORE_READ(inode, i_generation);
    out->mode = BPF_CORE_READ(inode, i_mode);
    out->size = BPF_CORE_READ(inode, i_size);
    sb = BPF_CORE_READ(inode, i_sb);
    if (sb) {
        out->dev = (__u64)BPF_CORE_READ(sb, s_dev);
        bpf_core_read(&out->uuid, sizeof(out->uuid), &sb->s_uuid);
        out->has_uuid = 1;
        if (BPF_CORE_READ(sb, s_magic) == 0x9123683EULL) {
            struct btrfs_inode *bi = (struct btrfs_inode *)(
                (char *)inode - __builtin_offsetof(struct btrfs_inode, vfs_inode));
            struct btrfs_root *root = NULL;
            __u64 subvol = 0;
            BPF_CORE_READ_INTO(&root, bi, root);
            if (root) {
                BPF_CORE_READ_INTO(&subvol, root, root_key.objectid);
                out->subvol_id = subvol;
                out->has_subvol = 1;
            }
        }
    }
    *ok = 1;
}

SEC("lsm.s/bprm_check_security")
int BPF_PROG(lsm_bprm_check, struct linux_binprm *bprm)
{
    struct id_event ev = {};
    struct file *f = NULL;
    struct inode *inode = NULL;
    int ok = 0;
    __u64 pidtgid = bpf_get_current_pid_tgid();

    ev.ts_ns = bpf_ktime_get_ns();
    ev.type = ID_EV_LSM_BPRM;
    ev.pid = (__u32)pidtgid;
    ev.tgid = (__u32)(pidtgid >> 32);
    ev.flags = ID_F_LSM;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    if (bprm) {
        /* Direct BTF pointer read keeps the inode pointer trusted for storage. */
        f = bprm->file;
        if (f) {
            read_file_ident(f, &ev.bprm, &ok);
            if (ok) {
                ev.flags |= ID_F_BPRM_PRESENT;
                if (ev.bprm.has_uuid)
                    ev.flags |= ID_F_UUID_PRESENT;
                if (ev.bprm.has_subvol)
                    ev.flags |= ID_F_SUBVOL_PRESENT;
            }
            inode = f->f_inode;
        }
    }
    if (inode) {
        struct inode_store_val zero = {};
        struct inode_store_val *iv =
            (struct inode_store_val *)bpf_inode_storage_get(
                &lsm_inode_ident, inode, &zero,
                BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (iv) {
            ev.extra = (__u32)iv->count;
            ev.flags |= ID_F_INODE_STORAGE;
            if (iv->count > 0)
                ev.flags |= ID_F_INODE_EXISTING;
            iv->count++;
            iv->last_pid = ev.pid;
        }
    }
    bpf_ringbuf_output(&lsm_events, &ev, sizeof(ev), 0);
    return 0; /* allow */
}

char LICENSE[] SEC("license") = "GPL";
