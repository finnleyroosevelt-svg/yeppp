// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "enforcement_event.h"

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef EPERM
#define EPERM 1
#endif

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
        /* Btrfs subvolume extraction is intentionally omitted here: the required
           types are not part of the portable BTF/vmlinux interface used by
           CO-RE builds. dev/inode/generation/uuid remain sufficient for
           identity matching. */
        (void)sb;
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

static __always_inline int current_approved(struct enf_ident *recorded)
{
    struct enf_ident current_mm = {};
    int mm_ok = 0;
    struct enf_policy *pol;
    __u32 gen_idx = 0;
    __u32 *cur_gen = NULL;

    read_task_ident((struct task_struct *)bpf_get_current_task_btf(), &current_mm, &mm_ok);
    if (!mm_ok || !ident_equal(recorded, &current_mm))
        return 0;

    pol = (struct enf_policy *)bpf_map_lookup_elem(&policy_map, recorded);
    if (!pol || !pol->allow)
        return 0;
    if (pol->version != ENF_POLICY_VERSION)
        return 0;
    if (pol->expiry_ns != 0 && bpf_ktime_get_boot_ns() >= pol->expiry_ns)
        return 0;
    if (pol->generation != 0) {
        cur_gen = (__u32 *)bpf_map_lookup_elem(&policy_gen, &gen_idx);
        if (!cur_gen || pol->generation != *cur_gen)
            return 0;
    }
    return 1;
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
        (void)bf;
        (void)bprm_ok;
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

SEC("tracepoint/sched/sched_process_exit")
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

SEC("lsm/socket_connect")
int BPF_PROG(handle_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct enf_ident recorded = {};
    struct enf_ident *ts;
    struct enf_ident init = {};
    int has_recorded = 0;
    __u16 port = 0;
    __be32 addr = 0;
    __u8 ipv6_addr[16] = {};

    if (address && address->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)address;
        addr = sin->sin_addr.s_addr;
        port = sin->sin_port;
    } else if (address && address->sa_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
        __builtin_memcpy(ipv6_addr, sin6->sin6_addr.in6_u.u6_addr8, 16);
        addr = 1; /* non-zero sentinel to trigger enforcement path */
        port = sin6->sin6_port;
    }

    /* General-purpose enforcement: all destinations. */
    if (addr == 0 || port == 0)
        return 0;

    if (task) {
        ts = (struct enf_ident *)bpf_task_storage_get(&task_ident, task, &init, 0);
        if (ts) {
            recorded = *ts;
            has_recorded = 1;
        } else {
            struct proc_key key = {};
            key.tgid = BPF_CORE_READ(task, tgid);
            key.start_boottime = BPF_CORE_READ(task, start_boottime);
            struct enf_ident *stored = (struct enf_ident *)bpf_map_lookup_elem(&proc_ident, &key);
            if (stored) {
                recorded = *stored;
                has_recorded = 1;
            }
        }
    }

    if (!has_recorded) {
        struct enf_event ev = {};
        fill_common(&ev);
        ev.type = ENF_EV_CONNECT;
        ev.mm = recorded;
        ev.dst_addr = addr;
        __builtin_memcpy(ev.dst_addr6, ipv6_addr, 16);
        ev.dst_port = port;
        ev.family = (address && address->sa_family == AF_INET6) ? AF_INET6 : AF_INET;
        {
            struct sock *_sk = NULL;
            if (sock)
                _sk = sock->sk;
            if (_sk)
                ev.protocol = _sk->sk_protocol;
            else
                ev.protocol = 6;
        }
        ev.verdict = 1; /* denied */
        bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
        return -EPERM;
    }

    if (!current_approved(&recorded)) {
        struct enf_event ev = {};
        fill_common(&ev);
        ev.type = ENF_EV_CONNECT;
        ev.mm = recorded;
        ev.dst_addr = addr;
        __builtin_memcpy(ev.dst_addr6, ipv6_addr, 16);
        ev.dst_port = port;
        ev.family = (address && address->sa_family == AF_INET6) ? AF_INET6 : AF_INET;
        {
            struct sock *_sk = NULL;
            if (sock)
                _sk = sock->sk;
            if (_sk)
                ev.protocol = _sk->sk_protocol;
            else
                ev.protocol = 6;
        }
        ev.verdict = 1; /* denied */
        bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
        return -EPERM;
    }

    return 0;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(handle_socket_sendmsg, struct socket *sock, struct msghdr *msg, int size)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct enf_ident recorded = {};
    struct enf_ident *ts;
    struct enf_ident init = {};
    int has_recorded = 0;
    __be32 addr = 0;
    __u16 port = 0;
    __u8 ipv6_addr[16] = {};

    /* Try to determine destination from msg_name (unconnected) or socket peer. */
    if (msg && msg->msg_name) {
        struct sockaddr *sa = (struct sockaddr *)msg->msg_name;
        if (sa->sa_family == AF_INET) {
            struct sockaddr_in *sin = (struct sockaddr_in *)sa;
            addr = sin->sin_addr.s_addr;
            port = sin->sin_port;
        } else if (sa->sa_family == AF_INET6) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)sa;
            __builtin_memcpy(ipv6_addr, sin6->sin6_addr.in6_u.u6_addr8, 16);
            addr = 1;
            port = sin6->sin6_port;
        }
    }
    if (addr == 0 && sock) {
        struct sock *sk = sock->sk;
        if (sk) {
            __u16 fam = sk->__sk_common.skc_family;
            if (fam == AF_INET) {
                addr = sk->__sk_common.skc_daddr;
                port = sk->__sk_common.skc_dport;
            } else if (fam == AF_INET6) {
                __builtin_memcpy(ipv6_addr, sk->__sk_common.skc_v6_daddr.in6_u.u6_addr8, 16);
                addr = 1;
                port = sk->__sk_common.skc_dport;
            }
        }
    }

    /* General-purpose enforcement: all destinations. */
    /* If we could not determine destination, fail-open (cannot enforce). */
    if (addr == 0)
        return 0;

    if (task) {
        ts = (struct enf_ident *)bpf_task_storage_get(&task_ident, task, &init, 0);
        if (ts) {
            recorded = *ts;
            has_recorded = 1;
        } else {
            struct proc_key key = {};
            key.tgid = BPF_CORE_READ(task, tgid);
            key.start_boottime = BPF_CORE_READ(task, start_boottime);
            struct enf_ident *stored = (struct enf_ident *)bpf_map_lookup_elem(&proc_ident, &key);
            if (stored) {
                recorded = *stored;
                has_recorded = 1;
            }
        }
    }

    if (!has_recorded) {
        struct enf_event ev = {};
        fill_common(&ev);
        ev.type = ENF_EV_CONNECT;
        ev.mm = recorded;
        ev.dst_addr = addr;
        ev.dst_port = port;
        ev.family = (addr == 0 ? 0 : (msg && msg->msg_name && ((struct sockaddr *)msg->msg_name)->sa_family == AF_INET6) ? AF_INET6 : AF_INET);
        {
            struct sock *_sk = NULL;
            if (sock)
                _sk = sock->sk;
            if (_sk)
                ev.protocol = _sk->sk_protocol;
            else
                ev.protocol = (msg ? 0 : 0);
        }
        ev.verdict = 1;
        if (addr != 0)
            bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
        return -EPERM;
    }

    if (!current_approved(&recorded)) {
        struct enf_event ev = {};
        fill_common(&ev);
        ev.type = ENF_EV_CONNECT;
        ev.mm = recorded;
        ev.dst_addr = addr;
        __builtin_memcpy(ev.dst_addr6, ipv6_addr, 16);
        ev.dst_port = port;
        ev.family = 2;
        {
            struct sock *_sk = NULL;
            if (sock)
                _sk = sock->sk;
            if (_sk)
                ev.protocol = _sk->sk_protocol;
            else
                ev.protocol = 0;
        }
        ev.verdict = 1;
        if (addr != 0)
            bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
        return -EPERM;
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
