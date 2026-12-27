/* PID reuse experiment: same PID, new process, composite key vs PID-only map. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int child_connect(const char *ip, long port, const char *case_id)
{
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, ip, &dst.sin_addr);
    dst.sin_port = htons((uint16_t)port);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 3;
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        printf("CONNECT_FAIL case=%s pid=%ld errno=%d (%s)\n",
               case_id, (long)getpid(), errno, strerror(errno));
        close(fd);
        return 4;
    }
    char exe[512] = "unavailable";
    ssize_t r = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (r > 0)
        exe[r] = '\0';
    char payload[1024];
    int n = snprintf(payload, sizeof(payload),
                     "OBSIDIAN-IDENTITY/1 case=%s client=PIDREUSE pid=%ld exe=%s\n",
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

int main(int argc, char **argv)
{
    if (argc != 8) {
        fprintf(stderr,
                "usage: %s <ip> <port> <prefix> <old_exec> <new_exec> "
                "<uid> <gid>\n", argv[0]);
        return 2;
    }
    const char *ip = argv[1];
    long port = strtol(argv[2], NULL, 10);
    const char *prefix = argv[3];
    const char *old_exec = argv[4];
    const char *new_exec = argv[5];
    (void)new_exec; /* new process deliberately does not exec */
    uid_t uid = (uid_t)strtoul(argv[6], NULL, 10);
    gid_t gid = (gid_t)strtoul(argv[7], NULL, 10);

    char old_case[256], new_case[256];
    snprintf(old_case, sizeof(old_case), "%s-old", prefix);
    snprintf(new_case, sizeof(new_case), "%s-new-same-pid", prefix);

    pid_t p1 = fork();
    if (p1 == 0) {
        setgid(gid);
        setuid(uid);
        char *const v[] = { (char *)old_exec, old_case, (char *)ip, argv[2],
                            NULL };
        execv(old_exec, v);
        _exit(127);
    }
    if (p1 < 0) {
        perror("fork old");
        return 3;
    }
    printf("OLD_CHILD_PID=%ld\n", (long)p1);
    fflush(stdout);
    int st;
    waitpid(p1, &st, 0);
    printf("OLD_CHILD_DONE status=%d\n", st);
    fflush(stdout);

    const char *lastpid = "/proc/sys/kernel/ns_last_pid";
    for (int attempt = 0; attempt < 8; attempt++) {
        int fd = open(lastpid, O_WRONLY);
        if (fd < 0) {
            printf("NS_LAST_PID_OPEN_FAIL errno=%d (%s)\n",
                   errno, strerror(errno));
            return 5;
        }
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "%ld\n", (long)p1 - 1);
        if (write(fd, buf, (size_t)n) != n) {
            printf("NS_LAST_PID_WRITE_FAIL errno=%d (%s)\n",
                   errno, strerror(errno));
            close(fd);
            return 5;
        }
        close(fd);
        pid_t p2 = fork();
        if (p2 == 0) {
            setgid(gid);
            setuid(uid);
            /* No exec: this process keeps the parent executable identity. */
            _exit(child_connect(ip, port, new_case));
        }
        if (p2 < 0) {
            perror("fork new");
            return 6;
        }
        waitpid(p2, &st, 0);
        printf("NEW_ATTEMPT=%d pid=%ld status=%d\n", attempt, (long)p2, st);
        fflush(stdout);
        if (p2 == p1) {
            printf("PID_REUSE_CONFIRMED pid=%ld\n", (long)p1);
            fflush(stdout);
            return 0;
        }
        if (p2 > p1) {
            printf("PID_REUSE_FAILED old=%ld new=%ld\n", (long)p1, (long)p2);
            return 7;
        }
    }
    printf("PID_REUSE_FAILED attempts exhausted\n");
    return 7;
}
