// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "enforcement_event.h"

#ifndef SOL_SOCKET
#define SOL_SOCKET 1
#endif
#ifndef SO_MARK
#define SO_MARK 36
#endif

#define MAX_PROC 16384
#define TEST_DST_ADDR 0x010200C0u
#define TEST_DST_PORT 18080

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
    __type(value, struct enf_ident);
    __uint(max_entries, MAX_PROC);
} proc_ident SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct enf_ident);
} task_ident SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct enf_ident);
    __type(value, struct enf_policy);
    __uint(max_entries, 256);
} policy_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} policy_gen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} diag_counters SEC(".maps");

static __always_inline int ident_equal(const struct enf_ident *a,
                                       const struct enf_ident *b)
{
    const __u64 *ua = (const __u64 *)a->uuid;
    const __u64 *ub = (const __u64 *)b->uuid;
    if (a->dev != b->dev || a->ino != b->ino ||
        a->generation != b->generation ||
        a->has_uuid != b->has_uuid ||
        a->has_subvol != b->has_subvol)
        return 0;
    if (a->has_subvol && a->subvol_id != b->subvol_id)
        return 0;
    return ua[0] == ub[0] && ua[1] == ub[1];
}

static __always_inline void read_file_ident(struct file *f,
                                            struct enf_ident *out,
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
                                            struct enf_ident *out,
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

static __always_inline void fill_common(struct enf_event *ev)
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
    struct enf_event ev = {};
    struct proc_key key = {};
    struct file *bf = NULL;
    int mm_ok = 0, bprm_ok = 0;
    struct enf_ident init = {};

    fill_common(&ev);
    ev.type = ENF_EV_EXEC;
    if (task)
        ev.start_boottime = BPF_CORE_READ(task, start_boottime);

    if (bprm) {
        bf = BPF_CORE_READ(bprm, file);
        read_file_ident(bf, &ev.bprm, &bprm_ok);
    }
    read_task_ident(task, &ev.mm, &mm_ok);

    key.tgid = ev.tgid;
    key.start_boottime = ev.start_boottime;

    if (mm_ok) {
        bpf_map_update_elem(&proc_ident, &key, &ev.mm, BPF_ANY);
        init = ev.mm;
        struct enf_ident *ts = (struct enf_ident *)bpf_task_storage_get(
            &task_ident, task, &init, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (ts)
            *ts = ev.mm;
    }

    bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
    struct enf_ident ident = {};
    struct enf_ident *ts;
    struct proc_key key = {};
    int ok = 0;

    if (!parent || !child)
        return 0;

    ts = (struct enf_ident *)bpf_task_storage_get(&task_ident, parent, &ident, 0);
    if (ts) {
        ident = *ts;
        ok = 1;
    } else {
        read_task_ident(parent, &ident, &ok);
    }
    if (!ok)
        return 0;

    /* Create child task storage first; on failure leave child unknown. */
    struct enf_ident *cts = (struct enf_ident *)bpf_task_storage_get(
        &task_ident, child, &ident, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!cts)
        return 0;
    *cts = ident;

    key.tgid = BPF_CORE_READ(child, tgid);
    key.start_boottime = BPF_CORE_READ(child, start_boottime);
    bpf_map_update_elem(&proc_ident, &key, &ident, BPF_ANY);

    return 0;
}

SEC("tracepoint/sched_process_exit")
int handle_exit(void *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct proc_key key = {};

    (void)ctx;
    if (task) {
        key.tgid = BPF_CORE_READ(task, tgid);
        key.start_boottime = BPF_CORE_READ(task, start_boottime);
        bpf_map_delete_elem(&proc_ident, &key);
    }
    return 0;
}

SEC("cgroup/connect4")
int handle_connect_enforce(struct bpf_sock_addr *ctx)
{
    struct enf_event ev = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct enf_ident recorded = {};
    struct enf_ident current_mm = {};
    int has_recorded = 0;
    int mm_ok = 0;
    struct enf_ident *ts = NULL;
    struct enf_ident init = {};
    struct proc_key key = {};
    struct enf_policy *pol;
    struct enf_ident lookup_key;
    __u32 gen_idx = 0;
    __u32 *cur_gen = NULL;
    __u32 mark = 0;
    int ret;

    fill_common(&ev);
    ev.type = ENF_EV_CONNECT;
    ev.dst_addr = ctx->user_ip4;
    ev.dst_port = ctx->user_port;
    ev.family = ctx->family;

    if (task) {
        ev.start_boottime = BPF_CORE_READ(task, start_boottime);
        key.tgid = ev.tgid;
        key.start_boottime = ev.start_boottime;

        ts = (struct enf_ident *)bpf_task_storage_get(&task_ident, task, &init, 0);
        if (ts) {
            recorded = *ts;
            has_recorded = 1;
        } else {
            struct enf_ident *stored =
                (struct enf_ident *)bpf_map_lookup_elem(&proc_ident, &key);
            if (stored) {
                recorded = *stored;
                has_recorded = 1;
            }
        }

        read_task_ident(task, &current_mm, &mm_ok);
    }

    if (has_recorded) {
        ev.stored = recorded;
        ev.flags |= 2;
    }
    if (mm_ok) {
        ev.mm = current_mm;
        ev.flags |= 4;
    }

    if (has_recorded && mm_ok && !ident_equal(&recorded, &current_mm)) {
        ev.verdict = 0;
        return 0;
    }

    if (!has_recorded) {
        ev.verdict = 0;
        return 0;
    }

    /* Policy scope is fixed to the test destination/port/protocol. */
    if (!(ev.dst_addr == TEST_DST_ADDR && ev.dst_port == bpf_htons(TEST_DST_PORT))) {
        ev.verdict = 0;
        return 0;
    }

    lookup_key = recorded;
    pol = (struct enf_policy *)bpf_map_lookup_elem(&policy_map, &lookup_key);
    if (!pol || !pol->allow) {
        ev.verdict = 0;
        return 0;
    }

    if (pol->version != ENF_POLICY_VERSION) {
        ev.verdict = 0;
        return 0;
    }

    cur_gen = (__u32 *)bpf_map_lookup_elem(&policy_gen, &gen_idx);
    if (!cur_gen || pol->generation != *cur_gen) {
        ev.verdict = 0;
        return 0;
    }

    /* Expiry uses bpf_ktime_get_ns() to match userspace CLOCK_MONOTONIC. */
    if (pol->expiry_ns != 0 && bpf_ktime_get_ns() >= pol->expiry_ns) {
        ev.verdict = 0;
        return 0;
    }

    mark = pol->mark;
    ret = bpf_setsockopt(ctx, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    if (ret != 0) {
        ev.verdict = 0;
        ev.err = ret;
        __u32 k = 0;
        __u64 *c = bpf_map_lookup_elem(&diag_counters, &k);
        if (c)
            __sync_fetch_and_add(c, 1);
        return 0;
    }

    ev.verdict = 1;
    ev.mark = mark;
    return 1;
}

char LICENSE[] SEC("license") = "GPL";
