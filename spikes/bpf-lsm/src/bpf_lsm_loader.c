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
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "enforcement_event.h"

#define PIN_DIR "/sys/fs/bpf/obsidian-lsm-spike/v1"
#define SOCK_PATH "/tmp/obsidian-lsm-spike.sock"
#define CGROUP_PATH "/sys/fs/cgroup/obsidian-lsm-spike-test"
#define OBJ_PATH "/opt/obsidian-lsm-enforcement/bpf_lsm_tracker.bpf.o"

static volatile int keep_running = 1;
static int do_approve(const char *name, __u32 expiry_sec, __u32 gen);
static int do_revoke(const char *name);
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

    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv >= 0) {
        struct sockaddr_un saddr;
        memset(&saddr, 0, sizeof(saddr));
        saddr.sun_family = AF_UNIX;
        strncpy(saddr.sun_path, SOCK_PATH, sizeof(saddr.sun_path)-1);
        unlink(SOCK_PATH);
        if (bind(srv, (struct sockaddr *)&saddr, sizeof(saddr)) == 0 && listen(srv, 16) == 0) {
            fcntl(srv, F_SETFL, O_NONBLOCK);
        } else {
            close(srv); srv = -1;
        }
    }

    while (keep_running) {
        if (rb) ring_buffer__poll(rb, 100);
        if (srv >= 0) {
            int cfd = accept(srv, NULL, NULL);
            if (cfd >= 0) {
                char cbuf[256];
                memset(cbuf, 0, sizeof(cbuf));
                ssize_t cr = read(cfd, cbuf, sizeof(cbuf)-1);
                if (cr > 0) {
                    char cmd[16] = {0}, name[8] = {0};
                    unsigned exp = 0, gen = 0;
                    if (sscanf(cbuf, "%15s %7s %u %u", cmd, name, &exp, &gen) >= 1) {
                        int r = 0;
                        char reply[256];
                        if (strcmp(cmd, "approve") == 0) {
                            r = do_approve(name, exp, gen);
                        } else if (strcmp(cmd, "revoke") == 0) {
                            r = do_revoke(name);
                        } else if (strcmp(cmd, "setgen") == 0) {
                            int fd = open_pinned_map("policy_gen");
                            if (fd >= 0) {
                                __u32 key = 0, g = gen;
                                bpf_map_update_elem(fd, &key, &g, BPF_ANY);
                                close(fd);
                                r = 0;
                            } else r = -1;
                        } else {
                            r = -1;
                        }
                        if (r == 0) snprintf(reply, sizeof(reply), "OK\n");
                        else snprintf(reply, sizeof(reply), "ERR %d\n", r);
                        write(cfd, reply, strlen(reply));
                    }
                }
                close(cfd);
            }
        }
        usleep(10000);
    }

    if (srv >= 0) { close(srv); unlink(SOCK_PATH); }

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


static int client_send_command(const char *cmdline) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 2; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCK_PATH, sizeof(addr.sun_path)-1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect daemon");
        close(fd);
        return 2;
    }
    if (write(fd, cmdline, strlen(cmdline)) < 0) { perror("write"); close(fd); return 2; }
    shutdown(fd, SHUT_WR);
    char buf[512];
    ssize_t n;
    int rc = 1;
    while ((n = read(fd, buf, sizeof(buf)-1)) > 0) {
        buf[n] = 0;
        fputs(buf, stdout);
        fflush(stdout);
        if (strncmp(buf, "OK", 2) == 0) rc = 0;
    }
    close(fd);
    return rc;
}

int main(int argc, char **argv){
    if (argc < 2) {
        fprintf(stderr, "usage: %s run|approve|revoke|setgen ...\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "run") == 0) return do_load(0);
    if (strcmp(argv[1], "approve") == 0) {
        if (argc < 5) { fprintf(stderr, "approve name expiry gen\n"); return 2; }
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "approve %s %s %s\n", argv[2], argv[3], argv[4]);
        return client_send_command(cmd);
    }
    if (strcmp(argv[1], "revoke") == 0) {
        if (argc < 3) { fprintf(stderr, "revoke name\n"); return 2; }
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "revoke %s\n", argv[2]);
        return client_send_command(cmd);
    }
    if (strcmp(argv[1], "setgen") == 0) {
        if (argc < 3) { fprintf(stderr, "setgen N\n"); return 2; }
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "setgen 0 %s\n", argv[2]);
        return client_send_command(cmd);
    }
    fprintf(stderr, "unknown command %s\n", argv[0]);
    return 2;
}
