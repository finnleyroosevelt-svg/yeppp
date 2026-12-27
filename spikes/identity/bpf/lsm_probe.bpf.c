// SPDX-License-Identifier: GPL-2.0
/*
 * Optional BPF LSM executable observation probe.
 * Observation only; returns 0 (allow) from bprm_check_security.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "id_event.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} lsm_events SEC(".maps");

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
    }
    *ok = 1;
}

SEC("lsm/bprm_check_security")
int lsm_bprm_check(struct linux_binprm *bprm)
{
    struct id_event ev = {};
    struct file *f = NULL;
    int ok = 0;
    __u64 pidtgid = bpf_get_current_pid_tgid();

    ev.ts_ns = bpf_ktime_get_ns();
    ev.type = ID_EV_LSM_BPRM;
    ev.pid = (__u32)pidtgid;
    ev.tgid = (__u32)(pidtgid >> 32);
    ev.flags = ID_F_LSM;
    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    if (bprm) {
        f = BPF_CORE_READ(bprm, file);
        read_file_ident(f, &ev.bprm, &ok);
        if (ok)
            ev.flags |= ID_F_BPRM_PRESENT;
    }
    bpf_ringbuf_output(&lsm_events, &ev, sizeof(ev), 0);
    return 0; /* allow */
}

char LICENSE[] SEC("license") = "GPL";
