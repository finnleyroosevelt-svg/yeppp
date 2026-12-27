/* Small connect/exec timing probe (not a full firewall benchmark). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static unsigned long long now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ULL +
           (unsigned long long)ts.tv_nsec;
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr,
                "usage: %s <connect|exec> <ip> <port> <count> <exec-path>\n",
                argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    const char *ip = argv[2];
    long port = strtol(argv[3], NULL, 10);
    int count = atoi(argv[4]);
    const char *exe = argv[5];
    if (count <= 0)
        return 2;

    if (strcmp(mode, "connect") == 0) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        inet_pton(AF_INET, ip, &dst.sin_addr);
        dst.sin_port = htons((uint16_t)port);
        unsigned long long t0 = now_ns();
        int ok = 0;
        for (int i = 0; i < count; i++) {
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd < 0)
                continue;
            if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) == 0)
                ok++;
            close(fd);
        }
        unsigned long long dt = now_ns() - t0;
        printf("BENCH mode=connect count=%d ok=%d total_ns=%llu avg_ns=%.1f\n",
               count, ok, dt, (double)dt / count);
        return 0;
    }
    if (strcmp(mode, "exec") == 0) {
        unsigned long long t0 = now_ns();
        int ok = 0;
        for (int i = 0; i < count; i++) {
            pid_t p = fork();
            if (p == 0) {
                char *const v[] = { (char *)exe, NULL };
                char *const e[] = { NULL };
                execve(exe, v, e);
                _exit(127);
            }
            if (p > 0) {
                int st;
                waitpid(p, &st, 0);
                if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
                    ok++;
            }
        }
        unsigned long long dt = now_ns() - t0;
        printf("BENCH mode=exec count=%d ok=%d total_ns=%llu avg_ns=%.1f\n",
               count, ok, dt, (double)dt / count);
        return 0;
    }
    return 2;
}
