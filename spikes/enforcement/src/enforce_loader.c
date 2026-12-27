#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "enforcement_event.h"

#define PIN_DIR "/sys/fs/bpf/obsidian-spike/v1"
#define STATE_DIR "/var/tmp/obsidian-enforce"
#define CGROUP_PATH "/sys/fs/cgroup/obsidian-spike-test"
#define OBJ_PATH "/opt/obsidian-enforcement/enforcement_tracker.bpf.o"

/* Reserved mark range for this disposable experiment. */
#define OBSIDIAN_MARK_BASE 0x10000000u
#define OBSIDIAN_MARK_LAST 0x1FFFFFFFu

static volatile int keep_running = 1;
static void on_sig(int s){ (void)s; keep_running = 0; }

static int ensure_dir(const char *p, mode_t m){
    if (mkdir(p, m) == 0) return 0;
    if (errno == EEXIST) return 0;
    return -1;
}

static int ensure_pin_dir(void){
    ensure_dir("/sys/fs/bpf/obsidian-spike", 0700);
    ensure_dir(PIN_DIR, 0700);
    return 0;
}

static int ensure_state_dir(void){
    ensure_dir(STATE_DIR, 0755);
    return 0;
}

static int ensure_cgroup(void){
    ensure_dir(CGROUP_PATH, 0755);
    return 0;
}

static int save_ident(const char *name, const struct enf_ident *id){
    char path[256];
    snprintf(path, sizeof(path), "%s/identity-%s", STATE_DIR, name);
    int fd = open(path, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    if (fd < 0) return -1;
    if (write(fd, id, sizeof(*id)) != sizeof(*id)){ close(fd); return -1; }
    close(fd);
    return 0;
}

static int load_ident(const char *name, struct enf_ident *id){
    char path[256];
    snprintf(path, sizeof(path), "%s/identity-%s", STATE_DIR, name);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    if (read(fd, id, sizeof(*id)) != sizeof(*id)){ close(fd); return -1; }
    close(fd);
    return 0;
}

static int handle_event(void *ctx, void *data, size_t size){
    const struct enf_event *ev = data;
    if (ev->type == ENF_EV_EXEC) {
        if (ev->comm[0] == 'X' || ev->comm[0] == 'Y') {
            char name[2] = { ev->comm[0], 0 };
            save_ident(name, &ev->mm);
            fprintf(stderr, "recorded identity for %s: ino=%llu subvol=%llu gen=%u\n",
                    name, (unsigned long long)ev->mm.ino,
                    (unsigned long long)ev->mm.subvol_id, ev->mm.generation);
        }
    }
    return 0;
}

static struct bpf_object *obj = NULL;

static int open_pinned_map(const char *name){
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", PIN_DIR, name);
    return bpf_obj_get(path);
}

static int allocate_mark(__u32 *out){
    int fd = open_pinned_map("mark_allocator");
    if (fd < 0) { perror("open mark_allocator"); return -1; }
    __u32 key = 0;
    __u32 next = 0;
    if (bpf_map_lookup_elem(fd, &key, &next) != 0)
        next = OBSIDIAN_MARK_BASE;
    if (next == 0)
        next = OBSIDIAN_MARK_BASE;
    if (next < OBSIDIAN_MARK_BASE || next > OBSIDIAN_MARK_LAST) {
        fprintf(stderr, "mark allocator exhausted or invalid\n");
        close(fd);
        return -1;
    }
    __u32 mark = next;
    next++;
    if (next == 0)
        next = OBSIDIAN_MARK_LAST + 1;
    if (bpf_map_update_elem(fd, &key, &next, BPF_ANY) != 0) {
        perror("update mark_allocator");
        close(fd);
        return -1;
    }
    close(fd);
    *out = mark;
    return 0;
}

static int nft_system(const char *cmd){
    char buf[512];
    snprintf(buf, sizeof(buf), "nft %s", cmd);
    return system(buf);
}

static int do_load(int reopen){
    struct bpf_program *prog;
    struct bpf_link *link;
    int err;

    ensure_pin_dir();
    ensure_state_dir();
    ensure_cgroup();

    obj = bpf_object__open_file(OBJ_PATH, NULL);
    if (libbpf_get_error(obj)) { fprintf(stderr, "open obj failed\n"); return -1; }

    err = bpf_object__load(obj);
    if (err) { fprintf(stderr, "load failed: %d\n", err); return -1; }

    struct bpf_map *m;
    bpf_object__for_each_map(m, obj) {
        const char *name = bpf_map__name(m);
        char pinpath[256];
        snprintf(pinpath, sizeof(pinpath), "%s/%s", PIN_DIR, name);
        bpf_map__pin(m, pinpath);
    }

    /* Initialize allocator if needed. */
    {
        int afd = open_pinned_map("mark_allocator");
        if (afd >= 0) {
            __u32 key = 0, val = 0;
            if (bpf_map_lookup_elem(afd, &key, &val) != 0 || val == 0) {
                val = OBSIDIAN_MARK_BASE;
                bpf_map_update_elem(afd, &key, &val, BPF_ANY);
            }
            close(afd);
        }
    }

    bpf_object__for_each_program(prog, obj) {
        const char *name = bpf_program__name(prog);
        if (strcmp(name, "handle_connect_enforce") == 0) {
            int cgfd = open(CGROUP_PATH, O_RDONLY);
            if (cgfd < 0) { fprintf(stderr, "cgroup open failed\n"); return -1; }
            link = bpf_program__attach_cgroup(prog, cgfd);
            close(cgfd);
        } else {
            link = bpf_program__attach(prog);
        }
        if (libbpf_get_error(link)) {
            fprintf(stderr, "attach %s failed\n", name);
            return -1;
        }
        char linkpath[256];
        snprintf(linkpath, sizeof(linkpath), "%s/link_%s", PIN_DIR, name);
        bpf_link__pin(link, linkpath);
    }

    int mapfd = bpf_object__find_map_fd_by_name(obj, "policy_gen");
    if (mapfd >= 0) {
        __u32 key = 0, val = 1;
        bpf_map_update_elem(mapfd, &key, &val, BPF_ANY);
    }

    struct ring_buffer *rb = ring_buffer__new(bpf_object__find_map_fd_by_name(obj, "events"), handle_event, NULL, NULL);
    if (!rb) { fprintf(stderr, "ringbuf open failed\n"); }

    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    while (keep_running) {
        if (rb) ring_buffer__poll(rb, 100);
    }

    ring_buffer__free(rb);
    bpf_object__close(obj);
    return 0;
}

static int do_approve(const char *name, __u32 expiry_sec, __u32 gen){
    struct enf_ident id;
    if (load_ident(name, &id) != 0) {
        fprintf(stderr, "no identity for %s\n", name);
        return -1;
    }
    __u32 mark = 0;
    if (allocate_mark(&mark) != 0) {
        fprintf(stderr, "mark allocation failed\n");
        return -1;
    }

    int fd = open_pinned_map("policy_map");
    if (fd < 0) { perror("open policy_map"); return -1; }

    struct enf_policy pol = {0};
    pol.allow = 1;
    pol.mark = mark;
    if (expiry_sec) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        pol.expiry_ns = (unsigned long long)ts.tv_sec * 1000000000ULL + ts.tv_nsec + (unsigned long long)expiry_sec * 1000000000ULL;
    } else {
        pol.expiry_ns = 0;
    }
    pol.generation = gen;
    pol.version = ENF_POLICY_VERSION;
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        pol.created_ns = (unsigned long long)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
    }

    if (bpf_map_update_elem(fd, &id, &pol, BPF_ANY) != 0) {
        perror("update policy");
        close(fd);
        return -1;
    }

    if (gen) {
        int gfd = open_pinned_map("policy_gen");
        if (gfd >= 0) {
            __u32 key = 0;
            if (bpf_map_update_elem(gfd, &key, &gen, BPF_ANY) != 0) {
                perror("update policy_gen");
                bpf_map_delete_elem(fd, &id);
                close(gfd);
                close(fd);
                return -1;
            }
            close(gfd);
        }
    }

    char cmd[256];
    if (expiry_sec)
        snprintf(cmd, sizeof(cmd), "add element inet obsidian_test approved_marks { 0x%x timeout %us }", mark, expiry_sec);
    else
        snprintf(cmd, sizeof(cmd), "add element inet obsidian_test approved_marks { 0x%x }", mark);

    if (nft_system(cmd) != 0) {
        fprintf(stderr, "nftables update failed; rolling back BPF policy\n");
        bpf_map_delete_elem(fd, &id);
        close(fd);
        return -1;
    }

    close(fd);
    printf("approved %s mark=0x%x expiry=%us gen=%u\n", name, mark, expiry_sec, gen);
    return 0;
}

static int do_revoke(const char *name){
    struct enf_ident id;
    if (load_ident(name, &id) != 0) {
        fprintf(stderr, "no identity for %s\n", name);
        return -1;
    }
    int fd = open_pinned_map("policy_map");
    if (fd < 0) { perror("open policy_map"); return -1; }

    struct enf_policy pol;
    memset(&pol, 0, sizeof(pol));
    __u32 mark = 0;
    if (bpf_map_lookup_elem(fd, &id, &pol) == 0)
        mark = pol.mark;

    /* Remove from nftables first. */
    if (mark != 0) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "delete element inet obsidian_test approved_marks { 0x%x }", mark);
        if (nft_system(cmd) != 0) {
            fprintf(stderr, "nftables deletion failed; BPF policy retained\n");
            close(fd);
            return -1;
        }
    }

    if (bpf_map_delete_elem(fd, &id) != 0) {
        fprintf(stderr, "BPF deletion failed after nftables deletion; reconciliation required\n");
        close(fd);
        return -1;
    }
    close(fd);
    printf("revoked %s\n", name);
    return 0;
}

static int do_setgen(__u32 gen){
    int fd = open_pinned_map("policy_gen");
    if (fd < 0) { perror("open policy_gen"); return -1; }
    __u32 key = 0;
    bpf_map_update_elem(fd, &key, &gen, BPF_ANY);
    close(fd);
    printf("generation set to %u\n", gen);
    return 0;
}

int main(int argc, char **argv){
    if (argc < 2) {
        fprintf(stderr, "usage: %s run|approve|revoke|setgen ...\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "run") == 0) {
        return do_load(0);
    }
    if (strcmp(argv[1], "approve") == 0) {
        if (argc < 5) { fprintf(stderr, "approve name expiry gen\n"); return 2; }
        return do_approve(argv[2], (unsigned)strtoul(argv[3],NULL,10),
                          (unsigned)strtoul(argv[4],NULL,10));
    }
    if (strcmp(argv[1], "revoke") == 0) {
        if (argc < 3) { fprintf(stderr, "revoke name\n"); return 2; }
        return do_revoke(argv[2]);
    }
    if (strcmp(argv[1], "setgen") == 0) {
        if (argc < 3) { fprintf(stderr, "setgen N\n"); return 2; }
        return do_setgen((unsigned)strtoul(argv[2],NULL,10));
    }
    fprintf(stderr, "unknown command %s\n", argv[0]);
    return 2;
}
