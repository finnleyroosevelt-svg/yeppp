// SPDX-License-Identifier: GPL-2.0
/*
 * Stage 3 executable identity feasibility experiment.
 * Observation only: this program never denies connections or changes policy.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "id_event.h"

#define MAX_PROC 16384

struct proc_key {
    __u32 tgid;
    __u32 pad;
    __u64 start_boottime;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct proc_key);
    __type(value, struct id_ident);
    __uint(max_entries, MAX_PROC);
} proc_ident SEC(".maps");

/* Naive PID-only map kept to demonstrate PID reuse risk in the experiment. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct id_ident);
    __uint(max_entries, MAX_PROC);
} pid_only_ident SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct id_ident);
} task_ident SEC(".maps");

/* sched_process_fork uses __string() dynamic comm fields: each comm is a
 * 4-byte __data_loc descriptor, so the fixed entry layout is 24 bytes. */
struct fork_tp_ctx {
    __u64 common;
    __u32 parent_comm_loc;
    __s32 parent_pid;
    __u32 child_comm_loc;
    __s32 child_pid;
};

static __always_inline int ident_equal(const struct id_ident *a,
                                       const struct id_ident *b)
{
    const __u64 *ua = (const __u64 *)a->uuid;
    const __u64 *ub = (const __u64 *)b->uuid;
    return a->dev == b->dev && a->ino == b->ino &&
           a->generation == b->generation &&
           a->has_uuid == b->has_uuid &&
           ua[0] == ub[0] && ua[1] == ub[1];
}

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

static __always_inline void read_task_ident(struct task_struct *task,
                                            struct id_ident *out,
                                            int *ok)
{
    struct mm_struct *mm;
    struct file *exe = NULL;

    if (!task)
        return;
    mm = BPF_CORE_READ(task, mm);
    if (mm)
        exe = BPF_CORE_READ(mm, exe_file);
    read_file_ident(exe, out, ok);
}

static __always_inline void fill_common(struct id_event *ev)
{
    __u64 pidtgid = bpf_get_current_pid_tgid();

    ev->ts_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)pidtgid;
    ev->tgid = (__u32)(pidtgid >> 32);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
}

SEC("raw_tracepoint/sched_process_exec")
int handle_exec(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct linux_binprm *bprm = (struct linux_binprm *)ctx->args[2];
    struct id_event ev = {};
    struct proc_key key = {};
    struct file *bf = NULL;
    int bprm_ok = 0, mm_ok = 0;
    struct id_ident init = {};

    fill_common(&ev);
    ev.type = ID_EV_EXEC;
    if (task)
        ev.start_boottime = BPF_CORE_READ(task, start_boottime);

    if (bprm) {
        bf = BPF_CORE_READ(bprm, file);
        read_file_ident(bf, &ev.bprm, &bprm_ok);
    }
    if (bprm_ok)
        ev.flags |= ID_F_BPRM_PRESENT;
    read_task_ident(task, &ev.mm, &mm_ok);
    if (mm_ok)
        ev.flags |= ID_F_MM_PRESENT;
    if (bprm_ok && mm_ok && ident_equal(&ev.bprm, &ev.mm))
        ev.flags |= ID_F_BPRM_MATCH_MM;

    key.tgid = ev.tgid;
    key.start_boottime = ev.start_boottime;

    if (mm_ok) {
        bpf_map_update_elem(&proc_ident, &key, &ev.mm, BPF_ANY);
        bpf_map_update_elem(&pid_only_ident, &ev.tgid, &ev.mm, BPF_ANY);
        ev.stored = ev.mm;
        ev.flags |= ID_F_STORED_MAP;

        init = ev.mm;
        struct id_ident *ts = (struct id_ident *)bpf_task_storage_get(
            &task_ident, task, &init, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (ts) {
            *ts = ev.mm;
            ev.task_stored = *ts;
            ev.flags |= ID_F_TASK_STORAGE;
            if (ident_equal(ts, &ev.mm))
                ev.flags |= ID_F_TASK_STORAGE_MATCH_MM;
        }
    }

    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
    return 0;
}

/* Raw fork tracepoint propagates map state to the child task. */
SEC("raw_tracepoint/sched_process_fork")
int handle_fork_raw(struct bpf_raw_tracepoint_args *ctx)
{
    /* Raw tracepoint args are untrusted scalars; current is the parent task. */
    struct task_struct *parent = (struct task_struct *)bpf_get_current_task_btf();
    struct task_struct *child = (struct task_struct *)ctx->args[1];
    struct id_ident ident = {};
    struct id_ident *ts;
    struct proc_key key = {};
    int ok = 0;

    if (!parent || !child)
        return 0;

    ts = (struct id_ident *)bpf_task_storage_get(&task_ident, parent, &ident, 0);
    if (ts) {
        ident = *ts;
        ok = 1;
    } else {
        read_task_ident(parent, &ident, &ok);
    }
    if (!ok)
        return 0;

    key.tgid = BPF_CORE_READ(child, tgid);
    key.start_boottime = BPF_CORE_READ(child, start_boottime);
    bpf_map_update_elem(&proc_ident, &key, &ident, BPF_ANY);

    /* Child task pointer is not trusted in raw tracepoint context, so task
     * storage cannot be seeded here; the PID+start_key map covers the child. */
    return 0;
}

SEC("tracepoint/sched_process_fork")
int handle_fork_tp(struct fork_tp_ctx *ctx)
{
    struct id_event ev = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct id_ident ident = {};
    int ok = 0;
    struct id_ident *ts;

    fill_common(&ev);
    ev.type = ID_EV_FORK;
    if (task)
        ev.start_boottime = BPF_CORE_READ(task, start_boottime);
    ev.pid = (__u32)ctx->child_pid;
    ev.extra = (__u32)ctx->parent_pid;

    if (task) {
        ts = (struct id_ident *)bpf_task_storage_get(
            &task_ident, task, &ident, 0);
        if (ts) {
            ev.stored = *ts;
            ev.task_stored = *ts;
            ev.flags |= ID_F_TASK_STORAGE | ID_F_STORED_MAP;
            ok = 1;
        }
    }
    if (!ok) {
        read_task_ident(task, &ev.stored, &ok);
        if (ok)
            ev.flags |= ID_F_STORED_MAP;
    }
    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
    return 0;
}

SEC("tracepoint/sched_process_exit")
int handle_exit(void *ctx)
{
    struct id_event ev = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct proc_key key = {};
    struct id_ident *stored, *ts;
    int ok = 0;

    (void)ctx;
    fill_common(&ev);
    ev.type = ID_EV_EXIT;
    if (task)
        ev.start_boottime = BPF_CORE_READ(task, start_boottime);

    read_task_ident(task, &ev.mm, &ok);
    if (ok)
        ev.flags |= ID_F_MM_PRESENT;

    key.tgid = ev.tgid;
    key.start_boottime = ev.start_boottime;
    stored = (struct id_ident *)bpf_map_lookup_elem(&proc_ident, &key);
    if (stored) {
        ev.stored = *stored;
        ev.flags |= ID_F_STORED_MAP;
        if (ok && ident_equal(stored, &ev.mm))
            ev.flags |= ID_F_STORED_MATCH_MM;
    }
    if (task) {
        struct id_ident init = {};
        ts = (struct id_ident *)bpf_task_storage_get(
            &task_ident, task, &init, 0);
        if (ts) {
            ev.task_stored = *ts;
            ev.flags |= ID_F_TASK_STORAGE;
            if (ok && ident_equal(ts, &ev.mm))
                ev.flags |= ID_F_TASK_STORAGE_MATCH_MM;
        }
    }

    if (ev.pid == ev.tgid)
        bpf_map_delete_elem(&proc_ident, &key);

    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
    return 0;
}

static __always_inline void fill_connect_base(struct id_event *ev,
                                              struct bpf_sock_addr *ctx)
{
    struct id_ident *pid_only;

    fill_common(ev);
    ev->type = ID_EV_CONNECT;
    ev->dst_addr = ctx->user_ip4;
    ev->dst_port = ctx->user_port;
    ev->family = ctx->family;

    pid_only = (struct id_ident *)bpf_map_lookup_elem(&pid_only_ident, &ev->tgid);
    if (pid_only) {
        ev->pid_only = *pid_only;
        ev->flags |= ID_F_PID_ONLY;
    }
}

/* Map-only connect4 variant: no task BTF helper required. */
SEC("cgroup/connect4")
int handle_connect_map(struct bpf_sock_addr *ctx)
{
    struct id_event ev = {};

    fill_connect_base(&ev, ctx);
    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
    return 1; /* observation only: allow */
}

/* Connect4 variant that reads current->mm->exe_file via BTF. */
SEC("cgroup/connect4")
int handle_connect_task(struct bpf_sock_addr *ctx)
{
    struct id_event ev = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    int ok = 0;
    struct id_ident *stored;
    struct task_struct *stable_task = task;

    fill_connect_base(&ev, ctx);
    if (task)
        ev.start_boottime = BPF_CORE_READ(task, start_boottime);

    struct proc_key key = {
        .tgid = ev.tgid,
        .start_boottime = ev.start_boottime,
    };
    stored = (struct id_ident *)bpf_map_lookup_elem(&proc_ident, &key);
    if (stored) {
        ev.stored = *stored;
        ev.flags |= ID_F_STORED_MAP;
    }

    read_task_ident(task, &ev.mm, &ok);
    if (ok)
        ev.flags |= ID_F_MM_PRESENT;
    if (stored && ok && ident_equal(stored, &ev.mm))
        ev.flags |= ID_F_STORED_MATCH_MM;
    if ((ev.flags & ID_F_PID_ONLY) && ok &&
        ident_equal(&ev.pid_only, &ev.mm))
        ev.flags |= ID_F_PID_ONLY_MATCH_MM;

    if (task) {
        struct id_ident init = {};
        struct id_ident *ts = (struct id_ident *)bpf_task_storage_get(
            &task_ident, stable_task, &init, 0);
        if (ts) {
            ev.task_stored = *ts;
            ev.flags |= ID_F_TASK_STORAGE;
            if (ok && ident_equal(ts, &ev.mm))
                ev.flags |= ID_F_TASK_STORAGE_MATCH_MM;
        }
    }

    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
    return 1; /* observation only: allow */
}

char LICENSE[] SEC("license") = "GPL";
