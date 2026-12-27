// SPDX-License-Identifier: GPL-2.0
/*
 * Helper availability probe template.
 * Compile with -DPROG_KIND=<0 rawtp,1 tp,2 cgroup,3 lsm>
 *              -DHELPER_KIND=<1..9>
 * Return values are normalized to the valid range for every program type, so
 * a load failure is caused by the helper itself, not by a bad return value.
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

static __always_inline int probe_body(struct inode *inode)
{
#if HELPER_KIND == 1
    /* bpf_get_current_task_btf */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
    return t ? 0 : 1;
#elif HELPER_KIND == 2
    /* bpf_task_storage_get */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
    struct id_ident init = {};
    if (!t)
        return 1;
    void *p = bpf_task_storage_get(&tstore, t, &init,
                                   BPF_LOCAL_STORAGE_GET_F_CREATE);
    return p ? 0 : 1;
#elif HELPER_KIND == 3
    /* bpf_inode_storage_get */
    if (!inode)
        return 1;
    {
        struct id_ident init = {};
        void *p = bpf_inode_storage_get(&istore, inode, &init,
                                        BPF_LOCAL_STORAGE_GET_F_CREATE);
        return p ? 0 : 1;
    }
#elif HELPER_KIND == 4
    /* bpf_map_lookup_elem */
    __u32 key = 0;
    __u64 *v = (__u64 *)bpf_map_lookup_elem(&hmap, &key);
    return v ? 0 : 1;
#elif HELPER_KIND == 5
    /* bpf_probe_read_kernel */
    struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
    __u64 v = 0;
    long r;
    if (!t)
        return 1;
    r = bpf_probe_read_kernel(&v, sizeof(v), t);
    return r == 0 ? 0 : 1;
#elif HELPER_KIND == 6
    /* bpf_ringbuf_output */
    struct id_event ev = {};
    long r = bpf_ringbuf_output(&rb, &ev, sizeof(ev), 0);
    return r == 0 ? 0 : 1;
#elif HELPER_KIND == 7
    /* bpf_ringbuf_reserve + bpf_ringbuf_submit */
    void *p = bpf_ringbuf_reserve(&rb, sizeof(struct id_event), 0);
    if (!p)
        return 1;
    bpf_ringbuf_submit(p, 0);
    return 0;
#elif HELPER_KIND == 8
    /* bpf_get_current_pid_tgid */
    __u64 v = bpf_get_current_pid_tgid();
    return v ? 0 : 1;
#elif HELPER_KIND == 9
    /* bpf_get_current_comm */
    char buf[16];
    long r = bpf_get_current_comm(buf, sizeof(buf));
    return r == 0 ? 0 : 1;
#else
#error "HELPER_KIND not defined"
#endif
}

#if PROG_KIND == 0
SEC("raw_tracepoint/sched_process_exec")
int probe_raw(struct bpf_raw_tracepoint_args *ctx)
{
    (void)ctx;
    /* Runtime value prevents the inode-storage branch from being folded out.
     * For program types that reject the helper, the verifier reports the
     * helper/program-type error before checking this pointer's BTF type. */
    struct inode *inode = (struct inode *)bpf_get_current_task_btf();
    return probe_body(inode);
}
#elif PROG_KIND == 1
SEC("tracepoint/sched_process_fork")
int probe_tp(void *ctx)
{
    (void)ctx;
    struct inode *inode = (struct inode *)bpf_get_current_task_btf();
    return probe_body(inode);
}
#elif PROG_KIND == 2
SEC("cgroup/connect4")
int probe_cg(struct bpf_sock_addr *ctx)
{
    (void)ctx;
    struct inode *inode = (struct inode *)bpf_get_current_task_btf();
    return probe_body(inode);
}
#elif PROG_KIND == 3
SEC("lsm/bprm_check_security")
int BPF_PROG(probe_lsm, struct linux_binprm *bprm)
{
    struct inode *inode = NULL;
    int r;
    if (bprm && bprm->file)
        inode = bprm->file->f_inode;
    r = probe_body(inode);
    return r ? -1 : 0;
}
#elif PROG_KIND == 4
SEC("lsm.s/bprm_check_security")
int BPF_PROG(probe_lsm_sleep, struct linux_binprm *bprm)
{
    struct inode *inode = NULL;
    int r;
    if (bprm && bprm->file)
        inode = bprm->file->f_inode;
    r = probe_body(inode);
    return r ? -1 : 0;
}
#else
#error "PROG_KIND not defined"
#endif

char LICENSE[] SEC("license") = "GPL";
