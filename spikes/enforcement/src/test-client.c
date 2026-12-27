#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>

#ifndef CLIENT_ID
#define CLIENT_ID "X"
#endif

static int send_mode = 0;

static int do_connect(const char *ip, int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        perror("socket");
        return 2;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        perror("inet_pton");
        close(s);
        return 2;
    }

    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        printf(CLIENT_ID " CONNECTED\n");
        if (send_mode) {
            const char *msg = "hello\n";
            if (send(s, msg, strlen(msg), 0) < 0) {
                perror("send");
            } else {
                char buf[128];
                ssize_t n = recv(s, buf, sizeof(buf) - 1, 0);
                if (n > 0) {
                    buf[n] = 0;
                    printf(CLIENT_ID " SEND_OK %s\n", buf);
                } else {
                    printf(CLIENT_ID " SEND_NOACK\n");
                }
            }
        }
        close(s);
        return 0;
    }

    if (errno == EPERM || errno == EACCES) {
        printf(CLIENT_ID " DENIED (errno=%d)\n", errno);
        close(s);
        return 1;
    }
    if (errno == ETIMEDOUT || errno == EAGAIN || errno == EWOULDBLOCK) {
        printf(CLIENT_ID " TIMEOUT (errno=%d)\n", errno);
        close(s);
        return 3;
    }
    printf(CLIENT_ID " OTHER_ERROR (errno=%d)\n", errno);
    close(s);
    return 2;
}

int main(int argc, char **argv)
{
    int fork_mode = 0;
    int idx = 1;
    if (argc > 1 && strcmp(argv[1], "--fork") == 0) {
        fork_mode = 1;
        idx = 2;
    }
    if (argc > idx && strcmp(argv[idx], "--send") == 0) {
        send_mode = 1;
        idx++;
    }
    if (argc - idx < 2) {
        fprintf(stderr, "usage: %s [--fork] IP PORT\n", argv[0]);
        return 2;
    }
    const char *ip = argv[idx];
    int port = atoi(argv[idx + 1]);

    if (fork_mode) {
        pid_t p = fork();
        if (p < 0) {
            perror("fork");
            return 2;
        }
        if (p == 0) {
            return do_connect(ip, port);
        }
        int status = 0;
        waitpid(p, &status, 0);
        if (WIFEXITED(status))
            return WEXITSTATUS(status);
        return 2;
    }
    return do_connect(ip, port);
}
