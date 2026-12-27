// SPDX-License-Identifier: GPL-2.0
/*
 * Helper availability probe template.
 * Compile with -DPROG_KIND=<0 rawtp,1 tp,2 cgroup,3 lsm>
 *              -DHELPER_KIND=<1..9>
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "id_event.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 16);
} hmap SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct id_ident);
} tstore SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_INODE_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct id_ident);
} istore SEC(".maps");

static __always_inline int probe_body(void)
{
#if HELPER_KIND == 1
    /* bpf_get_current_task_btf */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
    return t ? 0 : 3;
#elif HELPER_KIND == 2
    /* bpf_task_storage_get */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
    struct id_ident init = {};
    if (!t)
        return 3;
    void *p = bpf_task_storage_get(&tstore, t, &init,
                                   BPF_LOCAL_STORAGE_GET_F_CREATE);
    return p ? 0 : 4;
#elif HELPER_KIND == 3
    /* bpf_inode_storage_get */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
    struct mm_struct *mm;
    struct file *f = NULL;
    struct inode *i = NULL;
    struct id_ident init = {};
    if (!t)
        return 3;
    mm = BPF_CORE_READ(t, mm);
    if (mm)
        f = BPF_CORE_READ(mm, exe_file);
    if (f)
        i = BPF_CORE_READ(f, f_inode);
    if (!i)
        return 5;
    void *p = bpf_inode_storage_get(&istore, i, &init,
                                    BPF_LOCAL_STORAGE_GET_F_CREATE);
    return p ? 0 : 4;
#elif HELPER_KIND == 4
    /* bpf_map_lookup_elem */
    __u32 key = 0;
    __u64 *v = (__u64 *)bpf_map_lookup_elem(&hmap, &key);
    return v ? 0 : 0;
#elif HELPER_KIND == 5
    /* bpf_probe_read_kernel */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
    __u64 v = 0;
    long r;
    if (!t)
        return 3;
    r = bpf_probe_read_kernel(&v, sizeof(v), t);
    return r == 0 ? 0 : 6;
#elif HELPER_KIND == 6
    /* bpf_ringbuf_output */
    struct id_event ev = {};
    return bpf_ringbuf_output(&rb, &ev, sizeof(ev), 0) == 0 ? 0 : 7;
#elif HELPER_KIND == 7
    /* bpf_ringbuf_reserve + bpf_ringbuf_submit */
    void *p = bpf_ringbuf_reserve(&rb, sizeof(struct id_event), 0);
    if (!p)
        return 8;
    bpf_ringbuf_submit(p, 0);
    return 0;
#elif HELPER_KIND == 8
    /* bpf_get_current_pid_tgid */
    __u64 v = bpf_get_current_pid_tgid();
    return v ? 0 : 9;
#elif HELPER_KIND == 9
    /* bpf_get_current_comm */
    char buf[16];
    return bpf_get_current_comm(buf, sizeof(buf)) == 0 ? 0 : 10;
#else
#error "HELPER_KIND not defined"
#endif
}

#if PROG_KIND == 0
SEC("raw_tracepoint/sched_process_exec")
int probe_raw(struct bpf_raw_tracepoint_args *ctx)
{
    (void)ctx;
    return probe_body();
}
#elif PROG_KIND == 1
SEC("tracepoint/sched_process_fork")
int probe_tp(void *ctx)
{
    (void)ctx;
    return probe_body();
}
#elif PROG_KIND == 2
SEC("cgroup/connect4")
int probe_cg(struct bpf_sock_addr *ctx)
{
    (void)ctx;
    return probe_body();
}
#elif PROG_KIND == 3
SEC("lsm/bprm_check_security")
int probe_lsm(struct linux_binprm *bprm)
{
    (void)bprm;
    return probe_body();
}
#else
#error "PROG_KIND not defined"
#endif

char LICENSE[] SEC("license") = "GPL";
