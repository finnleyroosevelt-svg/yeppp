/* Process lifecycle tests for executable identity tracking. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

struct conn_args {
    const char *ip;
    long port;
    const char *case_id;
};

static int connect_once(const char *ip, long port, const char *case_id)
{
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1)
        return 2;
    dst.sin_port = htons((uint16_t)port);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 3;
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        printf("CONNECT_FAIL case=%s pid=%ld errno=%d (%s)\n",
               case_id, (long)getpid(), errno, strerror(errno));
        fflush(stdout);
        close(fd);
        return 4;
    }
    char exe[512] = "unavailable";
    ssize_t r = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (r > 0)
        exe[r] = '\0';
    char payload[1024];
    int n = snprintf(payload, sizeof(payload),
                     "OBSIDIAN-IDENTITY/1 case=%s client=LC pid=%ld exe=%s\n",
                     case_id, (long)getpid(), exe);
    (void)send(fd, payload, (size_t)n, 0);
    char ack[256];
    (void)recv(fd, ack, sizeof(ack), 0);
    close(fd);
    printf("CONNECT_OK case=%s pid=%ld exe=%s\n",
           case_id, (long)getpid(), exe);
    fflush(stdout);
    return 0;
}

static int child_connect(const struct conn_args *a, const char *suffix)
{
    char casebuf[256];
    snprintf(casebuf, sizeof(casebuf), "%s-%s", a->case_id, suffix);
    int rc = connect_once(a->ip, a->port, casebuf);
    _exit(rc);
}

static int clone_child(void *arg)
{
    return child_connect((const struct conn_args *)arg, "clone-child");
}

static void *thread_connect(void *arg)
{
    const struct conn_args *a = arg;
    char casebuf[256];
    snprintf(casebuf, sizeof(casebuf), "%s-thread", a->case_id);
    connect_once(a->ip, a->port, casebuf);
    return NULL;
}

static void *thread_exec(void *arg)
{
    char *const *v = arg;
    execv(v[0], v);
    printf("THREAD_EXEC_FAIL errno=%d (%s)\n", errno, strerror(errno));
    fflush(stdout);
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr,
                "usage: %s <mode> <ip> <port> <case-prefix> [args]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    struct conn_args a = { .ip = argv[2], .port = strtol(argv[3], NULL, 10),
                           .case_id = argv[4] };
    printf("LIFECYCLE_START mode=%s pid=%ld\n", mode, (long)getpid());
    fflush(stdout);

    if (strcmp(mode, "fork") == 0 || strcmp(mode, "rapid") == 0) {
        int count = strcmp(mode, "rapid") == 0 ? 20 : 1;
        for (int i = 0; i < count; i++) {
            char suffix[64];
            snprintf(suffix, sizeof(suffix), "child-%d", i);
            pid_t p = fork();
            if (p == 0)
                child_connect(&a, suffix);
            if (p < 0) {
                perror("fork");
                return 3;
            }
            int st;
            waitpid(p, &st, 0);
        }
        printf("LIFECYCLE_DONE mode=%s\n", mode);
        return 0;
    }
    if (strcmp(mode, "clone") == 0) {
        void *stack = malloc(1 << 16);
        pid_t p = clone(clone_child, stack + (1 << 16), SIGCHLD, &a);
        if (p < 0) {
            printf("CLONE_FAIL errno=%d (%s)\n", errno, strerror(errno));
            return 3;
        }
        int st;
        waitpid(p, &st, 0);
        printf("LIFECYCLE_DONE mode=clone\n");
        return 0;
    }
    if (strcmp(mode, "thread") == 0) {
        pthread_t th;
        if (pthread_create(&th, NULL, thread_connect, &a) != 0)
            return 3;
        pthread_join(th, NULL);
        printf("LIFECYCLE_DONE mode=thread\n");
        return 0;
    }
    if (strcmp(mode, "failed-exec") == 0) {
        pid_t p = fork();
        if (p == 0) {
            char *const v[] = { "/nonexistent/obsidian-no-such-exec", NULL };
            char *const e[] = { NULL };
            execve(v[0], v, e);
            printf("FAILED_EXEC errno=%d (%s) pid=%ld\n",
                   errno, strerror(errno), (long)getpid());
            fflush(stdout);
            _exit(child_connect(&a, "after-failed-exec"));
        }
        int st;
        waitpid(p, &st, 0);
        printf("LIFECYCLE_DONE mode=failed-exec\n");
        return 0;
    }
    if (strcmp(mode, "execve") == 0 || strcmp(mode, "execveat") == 0 ||
        strcmp(mode, "fexecve") == 0) {
        if (argc < 6) {
            fprintf(stderr, "mode %s needs target executable\n", mode);
            return 2;
        }
        const char *target = argv[5];
        pid_t p = fork();
        if (p == 0) {
            char casebuf[256];
            snprintf(casebuf, sizeof(casebuf), "%s-%s-child", a.case_id, mode);
            char *const v[] = { (char *)target, casebuf, argv[2], argv[3], NULL };
            char *const e[] = { NULL };
            if (strcmp(mode, "execve") == 0) {
                execve(target, v, e);
                printf("EXECVE_FAIL errno=%d (%s)\n", errno, strerror(errno));
            } else if (strcmp(mode, "execveat") == 0) {
                syscall(SYS_execveat, AT_FDCWD, target, v, e, 0);
                printf("EXECVEAT_FAIL errno=%d (%s)\n", errno, strerror(errno));
            } else {
                int fd = open(target, O_RDONLY);
                if (fd < 0) {
                    printf("FEXECVE_OPEN_FAIL errno=%d (%s)\n",
                           errno, strerror(errno));
                } else {
                    syscall(SYS_execveat, fd, "", v, e, AT_EMPTY_PATH);
                    printf("FEXECVE_FAIL errno=%d (%s)\n",
                           errno, strerror(errno));
                }
            }
            fflush(stdout);
            _exit(127);
        }
        int st;
        waitpid(p, &st, 0);
        printf("LIFECYCLE_DONE mode=%s status=%d\n", mode, st);
        return 0;
    }
    if (strcmp(mode, "repeated") == 0) {
        if (argc < 7) {
            fprintf(stderr, "repeated needs xpath ypath\n");
            return 2;
        }
        pid_t p = fork();
        if (p == 0) {
            char case1[256], case2[256];
            snprintf(case1, sizeof(case1), "%s-repeated-1", a.case_id);
            snprintf(case2, sizeof(case2), "%s-repeated-2", a.case_id);
            char *const v[] = { argv[5], case1, argv[2], argv[3],
                                argv[6], case2, NULL };
            execv(argv[5], v);
            _exit(127);
        }
        int st;
        waitpid(p, &st, 0);
        printf("LIFECYCLE_DONE mode=repeated status=%d\n", st);
        return 0;
    }
    if (strcmp(mode, "nonleader-exec") == 0) {
        if (argc < 6) {
            fprintf(stderr, "nonleader-exec needs xpath\n");
            return 2;
        }
        char casebuf[256];
        snprintf(casebuf, sizeof(casebuf), "%s-nonleader", a.case_id);
        char *const v[] = { argv[5], casebuf, argv[2], argv[3], NULL };
        pthread_t th;
        if (pthread_create(&th, NULL, thread_exec, v) != 0)
            return 3;
        pthread_join(th, NULL);
        printf("LIFECYCLE_FAIL mode=nonleader-exec\n");
        return 4;
    }
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
