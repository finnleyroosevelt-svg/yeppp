/* Observation-only libbpf loader and event logger for the identity experiment. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "../bpf/id_event.h"

static volatile sig_atomic_t stop_requested;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static int print_fn(enum libbpf_print_level level, const char *fmt, va_list args)
{
    (void)level;
    return vfprintf(stderr, fmt, args);
}

struct links {
    struct bpf_link *exec;
    struct bpf_link *fork_raw;
    struct bpf_link *fork_tp;
    struct bpf_link *exit_tp;
    struct bpf_link *connect;
};

struct poll_ctx {
    FILE *out;
    const char *origin;
    struct ring_buffer *rb;
};

static void json_ident(FILE *f, const struct id_ident *id)
{
    fprintf(f,
            "{\"dev\":%llu,\"dev_hex\":\"0x%llx\",\"ino\":%llu,"
            "\"subvol_id\":%llu,\"has_subvol\":%u,"
            "\"generation\":%u,\"mode\":%u,\"size\":%llu,"
            "\"has_uuid\":%u,\"uuid\":\"",
            (unsigned long long)id->dev, (unsigned long long)id->dev,
            (unsigned long long)id->ino,
            (unsigned long long)id->subvol_id, id->has_subvol,
            id->generation, id->mode,
            (unsigned long long)id->size, id->has_uuid);
    for (int i = 0; i < ID_UUID_LEN; i++)
        fprintf(f, "%02x", id->uuid[i]);
    fprintf(f, "\"}");
}

static const char *event_name(__u32 type)
{
    switch (type) {
    case ID_EV_EXEC: return "exec";
    case ID_EV_FORK: return "fork";
    case ID_EV_EXIT: return "exit";
    case ID_EV_CONNECT: return "connect";
    case ID_EV_LSM_BPRM: return "lsm_bprm";
    case ID_EV_FORK_RAW: return "fork_raw";
    default: return "unknown";
    }
}

static int handle_event(void *ctx, void *data, size_t len)
{
    struct poll_ctx *pc = ctx;
    const struct id_event *ev = data;

    if (len < sizeof(*ev))
        return 0;

    char comm[ID_COMM_LEN + 1];
    memcpy(comm, ev->comm, ID_COMM_LEN);
    comm[ID_COMM_LEN] = '\0';
    for (int i = 0; i < ID_COMM_LEN; i++) {
        if (comm[i] == '"' || comm[i] == '\\' || comm[i] == '\n' ||
            comm[i] == '\r' || comm[i] == '\t')
            comm[i] = '_';
    }

    char addr[INET_ADDRSTRLEN] = "0.0.0.0";
    struct in_addr in = { .s_addr = ev->dst_addr };
    inet_ntop(AF_INET, &in, addr, sizeof(addr));

    fprintf(pc->out,
            "{\"origin\":\"%s\",\"type\":\"%s\",\"type_id\":%u,"
            "\"ts_ns\":%llu,\"start_boottime\":%llu,"
            "\"pid\":%u,\"tgid\":%u,\"flags\":%u,\"comm\":\"%s\","
            "\"bprm\":",
            pc->origin, event_name(ev->type), ev->type,
            (unsigned long long)ev->ts_ns,
            (unsigned long long)ev->start_boottime,
            ev->pid, ev->tgid, ev->flags, comm);
    json_ident(pc->out, &ev->bprm);
    fprintf(pc->out, ",\"mm\":");
    json_ident(pc->out, &ev->mm);
    fprintf(pc->out, ",\"stored\":");
    json_ident(pc->out, &ev->stored);
    fprintf(pc->out, ",\"task_stored\":");
    json_ident(pc->out, &ev->task_stored);
    fprintf(pc->out, ",\"pid_only\":");
    json_ident(pc->out, &ev->pid_only);
    fprintf(pc->out,
            ",\"bprm_present\":%u,\"mm_present\":%u,"
            "\"stored_map\":%u,\"bprm_match_mm\":%u,"
            "\"stored_match_mm\":%u,\"task_storage\":%u,"
            "\"task_storage_match_mm\":%u,"
            "\"pid_only_present\":%u,\"pid_only_match_mm\":%u,"
            "\"inode_storage\":%u,\"inode_existing\":%u,"
            "\"subvol_present\":%u,"
            "\"dst_addr\":\"%s\",\"dst_port\":%u,\"family\":%u,"
            "\"extra\":%u,\"err\":%d}\n",
            !!(ev->flags & ID_F_BPRM_PRESENT),
            !!(ev->flags & ID_F_MM_PRESENT),
            !!(ev->flags & ID_F_STORED_MAP),
            !!(ev->flags & ID_F_BPRM_MATCH_MM),
            !!(ev->flags & ID_F_STORED_MATCH_MM),
            !!(ev->flags & ID_F_TASK_STORAGE),
            !!(ev->flags & ID_F_TASK_STORAGE_MATCH_MM),
            !!(ev->flags & ID_F_PID_ONLY),
            !!(ev->flags & ID_F_PID_ONLY_MATCH_MM),
            !!(ev->flags & ID_F_INODE_STORAGE),
            !!(ev->flags & ID_F_INODE_EXISTING),
            !!(ev->flags & ID_F_SUBVOL_PRESENT),
            addr, (unsigned)ntohs(ev->dst_port), ev->family,
            ev->extra, ev->err);
    fflush(pc->out);
    return 0;
}

static void put_link_error(FILE *status, const char *name,
                           struct bpf_link *link)
{
    long err = link ? libbpf_get_error(link) : (errno ? -errno : -EINVAL);
    if (err) {
        fprintf(status, "\"%s\":{\"attached\":false,\"error\":\"%s\",\"errno\":%ld}",
                name, strerror((int)-err), -err);
        fprintf(stderr, "ATTACH_FAIL %s: %s (errno=%ld)\n",
                name, strerror((int)-err), -err);
    } else {
        fprintf(status, "\"%s\":{\"attached\":true,\"error\":\"\",\"errno\":0}",
                name);
        fprintf(stderr, "ATTACH_OK %s\n", name);
    }
}

static int load_tracker(const char *path, struct bpf_object **out_obj,
                        FILE *status, const char **used_connect)
{
    struct bpf_object *obj;
    struct bpf_program *p;
    int err;

    obj = bpf_object__open_file(path, NULL);
    err = libbpf_get_error(obj);
    if (err) {
        fprintf(status, "\"tracker_open_error\":\"%s\",\"tracker_open_errno\":%d,",
                strerror((int)-err), (int)-err);
        return (int)err;
    }
    p = bpf_object__find_program_by_name(obj, "handle_connect_map");
    if (p)
        (void)bpf_program__set_autoload(p, false);
    err = bpf_object__load(obj);
    if (!err) {
        *used_connect = "handle_connect_task";
        *out_obj = obj;
        fprintf(status, "\"connect_task_load\":{\"loaded\":true,\"error\":\"\",\"errno\":0},");
        return 0;
    }
    int first_err = err;
    char first_msg[256];
    snprintf(first_msg, sizeof(first_msg), "%s", strerror(-err));
    fprintf(stderr, "CONNECT_TASK_LOAD_FAIL: %s (errno=%d)\n",
            first_msg, first_err);

    bpf_object__close(obj);
    obj = bpf_object__open_file(path, NULL);
    err = libbpf_get_error(obj);
    if (err)
        return (int)err;
    p = bpf_object__find_program_by_name(obj, "handle_connect_task");
    if (p)
        (void)bpf_program__set_autoload(p, false);
    err = bpf_object__load(obj);
    if (err) {
        fprintf(status,
                "\"connect_task_load\":{\"loaded\":false,\"error\":\"%s\",\"errno\":%d},"
                "\"map_connect_load\":{\"loaded\":false,\"error\":\"%s\",\"errno\":%d},",
                first_msg, first_err, strerror(-err), -err);
        fprintf(stderr, "MAP_CONNECT_LOAD_FAIL: %s (errno=%d)\n",
                strerror(-err), -err);
        bpf_object__close(obj);
        return err;
    }
    fprintf(stderr, "CONNECT_TASK_LOAD_FAIL_FALLBACK_MAP_ONLY\n");
    fprintf(status,
            "\"connect_task_load\":{\"loaded\":false,\"error\":\"%s\",\"errno\":%d},"
            "\"map_connect_load\":{\"loaded\":true,\"error\":\"\",\"errno\":0},",
            first_msg, first_err);
    *used_connect = "handle_connect_map";
    *out_obj = obj;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr,
                "usage: %s <tracker.bpf.o> <lsm.bpf.o|-> <events.jsonl> "
                "<status.json> <ready-file>\n", argv[0]);
        return 2;
    }
    const char *tracker_path = argv[1];
    const char *lsm_path = argv[2];
    const char *events_path = argv[3];
    const char *status_path = argv[4];
    const char *ready_path = argv[5];

    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    libbpf_set_print(print_fn);

    FILE *status = fopen(status_path, "w");
    if (!status) {
        perror("status");
        return 3;
    }
    FILE *out = fopen(events_path, "a");
    if (!out) {
        perror("events");
        return 3;
    }
    fprintf(status, "{\"kernel\":{\"pid\":%d},", (int)getpid());

    struct bpf_object *tobj = NULL;
    const char *used_connect = "none";
    if (load_tracker(tracker_path, &tobj, status, &used_connect) != 0) {
        fprintf(status, "\"loaded\":false}\n");
        fclose(status);
        fclose(out);
        fprintf(stderr, "FATAL: tracker object did not load\n");
        return 10;
    }
    fprintf(status, "\"loaded\":true,\"connect_program\":\"%s\",\"programs\":{",
            used_connect);

    struct links lk = {};
    int first = 1;
#define ATTACH(MEMBER, NAME, CALL)                                            \
    do {                                                                      \
        if (!first)                                                           \
            fprintf(status, ",");                                             \
        first = 0;                                                            \
        struct bpf_program *prog =                                            \
            bpf_object__find_program_by_name(tobj, NAME);                     \
        if (!prog) {                                                          \
            fprintf(status, "\"%s\":{\"attached\":false,\"error\":\"missing\"}", \
                    NAME);                                                    \
            fprintf(stderr, "PROGRAM_MISSING %s\n", NAME);                    \
            break;                                                            \
        }                                                                     \
        MEMBER = CALL;                                                        \
        put_link_error(status, NAME, MEMBER);                                 \
    } while (0)

    int cgfd = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY);
    if (cgfd < 0) {
        perror("open /sys/fs/cgroup");
        return 4;
    }
    ATTACH(lk.exec, "handle_exec",
           bpf_program__attach_raw_tracepoint(prog, "sched_process_exec"));
    ATTACH(lk.fork_raw, "handle_fork_raw",
           bpf_program__attach_raw_tracepoint(prog, "sched_process_fork"));
    ATTACH(lk.fork_tp, "handle_fork_tp",
           bpf_program__attach_tracepoint(prog, "sched", "sched_process_fork"));
    ATTACH(lk.exit_tp, "handle_exit",
           bpf_program__attach_tracepoint(prog, "sched", "sched_process_exit"));
    if (strcmp(used_connect, "handle_connect_task") == 0)
        ATTACH(lk.connect, "handle_connect_task",
               bpf_program__attach_cgroup(prog, cgfd));
    else
        ATTACH(lk.connect, "handle_connect_map",
               bpf_program__attach_cgroup(prog, cgfd));
    fprintf(status, "},");
    close(cgfd);

    long core_err = 0;
    if (!lk.exec)
        core_err = -EINVAL;
    else if (libbpf_get_error(lk.exec))
        core_err = libbpf_get_error(lk.exec);
    if (!lk.fork_raw)
        core_err = core_err ? core_err : -EINVAL;
    else if (libbpf_get_error(lk.fork_raw))
        core_err = core_err ? core_err : libbpf_get_error(lk.fork_raw);
    if (!lk.fork_tp)
        core_err = core_err ? core_err : -EINVAL;
    else if (libbpf_get_error(lk.fork_tp))
        core_err = core_err ? core_err : libbpf_get_error(lk.fork_tp);
    if (!lk.exit_tp)
        core_err = core_err ? core_err : -EINVAL;
    else if (libbpf_get_error(lk.exit_tp))
        core_err = core_err ? core_err : libbpf_get_error(lk.exit_tp);
    if (!lk.connect)
        core_err = core_err ? core_err : -EINVAL;
    else if (libbpf_get_error(lk.connect))
        core_err = core_err ? core_err : libbpf_get_error(lk.connect);
    if (core_err) {
        fprintf(stderr, "FATAL: a core BPF program failed to attach (error=%ld)\n",
                core_err);
        fprintf(status, "\"core_attach_error\":%ld}\n", core_err);
        fflush(status);
        fclose(status);
        fclose(out);
        return 11;
    }

    struct bpf_map *events_map = bpf_object__find_map_by_name(tobj, "events");
    struct poll_ctx pc = { .out = out, .origin = "tracker" };
    if (!events_map) {
        fprintf(stderr, "missing events map\n");
        return 5;
    }
    pc.rb = ring_buffer__new(bpf_map__fd(events_map), handle_event, &pc, NULL);
    if (libbpf_get_error(pc.rb)) {
        fprintf(stderr, "ring_buffer__new failed\n");
        return 5;
    }

    /* Optional BPF LSM probe. Failure is recorded, not hidden. */
    struct bpf_object *lobj = NULL;
    struct bpf_link *llink = NULL;
    struct ring_buffer *lsm_rb = NULL;
    fprintf(status, "\"lsm\":{");
    if (strcmp(lsm_path, "-") == 0) {
        fprintf(status, "\"requested\":false}");
    } else {
        fprintf(status, "\"requested\":true,");
        lobj = bpf_object__open_file(lsm_path, NULL);
        long oerr = libbpf_get_error(lobj);
        if (oerr) {
            fprintf(status,
                    "\"open\":false,\"open_error\":\"%s\",\"open_errno\":%ld,"
                    "\"loaded\":false,\"attached\":false}",
                    strerror((int)-oerr), -oerr);
            fprintf(stderr,
                    "LSM_OPEN_FAIL: %s (errno=%ld)\n",
                    strerror((int)-oerr), -oerr);
        } else {
            int lerr = bpf_object__load(lobj);
            if (lerr) {
                fprintf(status,
                        "\"open\":true,\"loaded\":false,\"load_error\":\"%s\","
                        "\"load_errno\":%d,\"attached\":false}",
                        strerror(-lerr), -lerr);
                fprintf(stderr,
                        "LSM_LOAD_FAIL: %s (errno=%d)\n",
                        strerror(-lerr), -lerr);
            } else {
                struct bpf_program *lp =
                    bpf_object__find_program_by_name(lobj, "lsm_bprm_check");
                if (!lp) {
                    fprintf(stderr, "LSM_PROGRAM_MISSING\n");
                    fprintf(status,
                            "\"open\":true,\"loaded\":true,"
                            "\"attached\":false,\"attach_error\":\"missing\"}");
                } else {
                    llink = bpf_program__attach_lsm(lp);
                    long aerr = libbpf_get_error(llink);
                    if (aerr) {
                        fprintf(status,
                                "\"open\":true,\"loaded\":true,\"attached\":false,"
                                "\"attach_error\":\"%s\",\"attach_errno\":%ld}",
                                strerror((int)-aerr), -aerr);
                        fprintf(stderr,
                                "LSM_ATTACH_FAIL: %s (errno=%ld)\n",
                                strerror((int)-aerr), -aerr);
                        llink = NULL;
                    } else {
                        struct bpf_map *lm =
                            bpf_object__find_map_by_name(lobj, "lsm_events");
                        static struct poll_ctx lsm_keep;
                        if (lm) {
                            lsm_keep.out = out;
                            lsm_keep.origin = "lsm";
                            lsm_keep.rb = NULL;
                            lsm_rb = ring_buffer__new(
                                bpf_map__fd(lm), handle_event, &lsm_keep, NULL);
                        }
                        if (lm && lsm_rb && !libbpf_get_error(lsm_rb)) {
                            fprintf(status,
                                    "\"open\":true,\"loaded\":true,"
                                    "\"attached\":true,\"attach_error\":\"\","
                                    "\"attach_errno\":0}");
                            fprintf(stderr, "LSM_ATTACH_OK\n");
                        } else {
                            fprintf(status,
                                    "\"open\":true,\"loaded\":true,"
                                    "\"attached\":true,\"ringbuf\":\"failed\"}");
                            fprintf(stderr, "LSM_RINGBUF_FAIL\n");
                        }
                    }
                }
            }
        }
    }
    fprintf(status, "}\n");
    fflush(status);

    FILE *rf = fopen(ready_path, "w");
    if (!rf) {
        perror("ready");
        return 6;
    }
    fprintf(rf, "ready\n");
    fclose(rf);
    fprintf(stderr, "OBSERVER_READY\n");

    while (!stop_requested) {
        ring_buffer__poll(pc.rb, 100);
        if (lsm_rb && !libbpf_get_error(lsm_rb))
            ring_buffer__poll(lsm_rb, 0);
    }

    /* Final drain. */
    ring_buffer__poll(pc.rb, 200);
    if (lsm_rb && !libbpf_get_error(lsm_rb))
        ring_buffer__poll(lsm_rb, 200);

    ring_buffer__free(pc.rb);
    if (lsm_rb && !libbpf_get_error(lsm_rb))
        ring_buffer__free(lsm_rb);
    if (llink)
        bpf_link__destroy(llink);
    if (lobj)
        bpf_object__close(lobj);
    if (lk.exec)
        bpf_link__destroy(lk.exec);
    if (lk.fork_raw)
        bpf_link__destroy(lk.fork_raw);
    if (lk.fork_tp)
        bpf_link__destroy(lk.fork_tp);
    if (lk.exit_tp)
        bpf_link__destroy(lk.exit_tp);
    if (lk.connect)
        bpf_link__destroy(lk.connect);
    bpf_object__close(tobj);
    fclose(out);
    fclose(status);
    fprintf(stderr, "OBSERVER_STOPPED\n");
    return 0;
}
