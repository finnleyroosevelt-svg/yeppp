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

#define PIN_DIR "/sys/fs/bpf/obsidian-lsm-spike/v1"
#define CGROUP_PATH "/sys/fs/cgroup/obsidian-lsm-spike-test"
#define OBJ_PATH "/opt/obsidian-lsm-enforcement/bpf_lsm_tracker.bpf.o"

static volatile int keep_running = 1;
static void on_sig(int s){ (void)s; keep_running = 0; }

/* In-memory identity store: no /var/tmp file. */
#define MAX_NAMES 8
struct name_ident { char name[2]; struct enf_ident id; int valid; };
static struct name_ident id_store[MAX_NAMES];

static int ensure_dir(const char *p, mode_t m){ if (mkdir(p, m) == 0) return 0; if (errno == EEXIST) return 0; return -1; }
static int ensure_pin_dir(void){ ensure_dir("/sys/fs/bpf/obsidian-lsm-spike", 0700); ensure_dir(PIN_DIR, 0700); return 0; }
static int ensure_cgroup(void){ ensure_dir(CGROUP_PATH, 0755); return 0; }

static int open_pinned_map(const char *name){
    char path[256]; snprintf(path, sizeof(path), "%s/%s", PIN_DIR, name);
    return bpf_obj_get(path);
}

static void store_ident(const char *name, const struct enf_ident *id){
    for (int i = 0; i < MAX_NAMES; i++) {
        if (!id_store[i].valid || strcmp(id_store[i].name, name) == 0) {
            snprintf(id_store[i].name, sizeof(id_store[i].name), "%s", name);
            id_store[i].id = *id;
            id_store[i].valid = 1;
            return;
        }
    }
}

static int load_ident(const char *name, struct enf_ident *id){
    for (int i = 0; i < MAX_NAMES; i++) {
        if (id_store[i].valid && strcmp(id_store[i].name, name) == 0) {
            *id = id_store[i].id;
            return 0;
        }
    }
    return -1;
}

static int handle_event(void *ctx, void *data, size_t size){
    const struct enf_event *ev = data;
    if (ev->type == ENF_EV_EXEC) {
        if (ev->comm[0] == 'X' || ev->comm[0] == 'Y') {
            char name[2] = { ev->comm[0], 0 };
            store_ident(name, &ev->mm);
            fprintf(stderr, "recorded identity for %s: ino=%llu subvol=%llu gen=%u\n",
                    name, (unsigned long long)ev->mm.ino,
                    (unsigned long long)ev->mm.subvol_id, ev->mm.generation);
        }
    }
    return 0;
}

static struct bpf_object *obj = NULL;

static int do_load(int reopen){
    struct bpf_program *prog;
    struct bpf_link *link = NULL;
    struct bpf_link *links[16];
    int nlinks = 0;
    int err;

    ensure_pin_dir();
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

    bpf_object__for_each_program(prog, obj) {
        const char *name = bpf_program__name(prog);
        if (strstr(name, "socket_") != NULL) {
            link = bpf_program__attach_lsm(prog);
        } else if (strcmp(name, "handle_connect_enforce") == 0) {
            int cgfd = open(CGROUP_PATH, O_RDONLY);
            if (cgfd < 0) { fprintf(stderr, "cgroup open failed\n"); return -1; }
            link = bpf_program__attach_cgroup(prog, cgfd);
            close(cgfd);
        } else {
            link = bpf_program__attach(prog);
        }
        if (libbpf_get_error(link)) {
            char ebuf[256];
            libbpf_strerror(libbpf_get_error(link), ebuf, sizeof(ebuf));
            fprintf(stderr, "attach %s failed: %s\n", name, ebuf);
            for (int i = 0; i < nlinks; i++)
                bpf_link__destroy(links[i]);
            return -1;
        }
        char linkpath[256];
        snprintf(linkpath, sizeof(linkpath), "%s/link_%s", PIN_DIR, name);
        if (bpf_link__pin(link, linkpath)) {
            fprintf(stderr, "pin link %s failed\n", name);
            bpf_link__destroy(link);
            for (int i = 0; i < nlinks; i++)
                bpf_link__destroy(links[i]);
            return -1;
        }
        if (nlinks < 16)
            links[nlinks++] = link;
    }

    int mapfd = bpf_object__find_map_fd_by_name(obj, "policy_gen");
    if (mapfd >= 0) {
        __u32 key = 0, val = 0;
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
        fprintf(stderr, "no identity for %s (no exec event seen)\n", name);
        return -1;
    }

    int fd = open_pinned_map("policy_map");
    if (fd < 0) { perror("open policy_map"); return -1; }

    struct enf_policy pol = {0};
    pol.allow = 1;
    pol.mark = 0;
    if (expiry_sec) {
        struct timespec ts;
        clock_gettime(CLOCK_BOOTTIME, &ts);
        pol.expiry_ns = (unsigned long long)ts.tv_sec * 1000000000ULL + ts.tv_nsec + (unsigned long long)expiry_sec * 1000000000ULL;
    } else {
        pol.expiry_ns = 0;
    }
    pol.generation = gen;
    pol.version = ENF_POLICY_VERSION;
    {
        struct timespec ts;
        clock_gettime(CLOCK_BOOTTIME, &ts);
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
                close(gfd); close(fd);
                return -1;
            }
            close(gfd);
        }
    }

    close(fd);
    printf("approved %s expiry=%us gen=%u (LSM, no mark)\n", name, expiry_sec, gen);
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

    if (bpf_map_delete_elem(fd, &id) != 0) {
        fprintf(stderr, "BPF deletion failed; reconciliation required\n");
        close(fd);
        return -1;
    }
    close(fd);
    printf("revoked %s\n", name);
    return 0;
}

int main(int argc, char **argv){
    if (argc < 2) {
        fprintf(stderr, "usage: %s run|approve|revoke|setgen ...\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "run") == 0) return do_load(0);
    if (strcmp(argv[1], "approve") == 0) {
        if (argc < 5) { fprintf(stderr, "approve name expiry gen\n"); return 2; }
        return do_approve(argv[2], (unsigned)strtoul(argv[3],NULL,10), (unsigned)strtoul(argv[4],NULL,10));
    }
    if (strcmp(argv[1], "revoke") == 0) {
        if (argc < 3) { fprintf(stderr, "revoke name\n"); return 2; }
        return do_revoke(argv[2]);
    }
    if (strcmp(argv[1], "setgen") == 0) {
        if (argc < 3) { fprintf(stderr, "setgen N\n"); return 2; }
        int fd = open_pinned_map("policy_gen");
        if (fd < 0) { perror("open policy_gen"); return 2; }
        __u32 key = 0, gen = (unsigned)strtoul(argv[2],NULL,10);
        bpf_map_update_elem(fd, &key, &gen, BPF_ANY);
        close(fd);
        printf("generation set to %u\n", gen);
        return 0;
    }
    fprintf(stderr, "unknown command %s\n", argv[0]);
    return 2;
}
