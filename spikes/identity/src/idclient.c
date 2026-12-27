/* Dynamic test client for executable identity experiments. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef CLIENT_ID
#define CLIENT_ID "X"
#endif

static int connect_timeout(int fd, const struct sockaddr_in *dst)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
    int rc = connect(fd, (const struct sockaddr *)dst, sizeof(*dst));
    if (rc == 0) {
        (void)fcntl(fd, F_SETFL, flags);
        return 0;
    }
    if (errno != EINPROGRESS)
        return -1;
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int pr;
    do {
        pr = poll(&pfd, 1, 3000);
    } while (pr < 0 && errno == EINTR);
    if (pr <= 0) {
        errno = pr == 0 ? ETIMEDOUT : errno;
        return -1;
    }
    int soerr = 0;
    socklen_t sl = sizeof(soerr);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) < 0)
        return -1;
    if (soerr) {
        errno = soerr;
        return -1;
    }
    (void)fcntl(fd, F_SETFL, flags);
    return 0;
}

static void exe_path(char *buf, size_t len)
{
    ssize_t r = readlink("/proc/self/exe", buf, len - 1);
    if (r > 0) {
        buf[r] = '\0';
    } else {
        snprintf(buf, len, "unavailable");
    }
}

int main(int argc, char **argv)
{
    if (argc != 4 && argc != 6) {
        fprintf(stderr,
                "usage: %s <case-id> <literal-ipv4> <port> "
                "[next-exec-path next-case]\n", argv[0]);
        return 2;
    }
    const char *case_id = argv[1];
    const char *ip = argv[2];
    long port = strtol(argv[3], NULL, 10);
    if (port < 1 || port > 65535) {
        fprintf(stderr, "bad port\n");
        return 2;
    }
    char exe[512];
    exe_path(exe, sizeof(exe));
    printf("CASE=%s CLIENT=%s PID=%ld TGID=%d EXE=%s\n",
           case_id, CLIENT_ID, (long)getpid(), (int)getpid(), exe);
    fflush(stdout);

    const char *waitfile = getenv("IDCLIENT_WAIT_FILE");
    if (waitfile && *waitfile) {
        printf("WAITING=%s\n", waitfile);
        fflush(stdout);
        for (int i = 0; i < 600; i++) {
            if (access(waitfile, F_OK) == 0)
                break;
            usleep(50000);
        }
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip, &dst.sin_addr) != 1) {
        fprintf(stderr, "bad ip\n");
        return 2;
    }
    dst.sin_port = htons((uint16_t)port);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 10;
    }
    if (connect_timeout(fd, &dst) != 0) {
        printf("RESULT=FAIL case=%s stage=connect errno=%d (%s)\n",
               case_id, errno, strerror(errno));
        fflush(stdout);
        close(fd);
        return 11;
    }
    printf("CONNECTED case=%s pid=%ld exe=%s\n",
           case_id, (long)getpid(), exe);
    fflush(stdout);

    char payload[1024];
    int n = snprintf(payload, sizeof(payload),
                     "OBSIDIAN-IDENTITY/1 case=%s client=%s pid=%ld exe=%s\n",
                     case_id, CLIENT_ID, (long)getpid(), exe);
    if (n <= 0 || n >= (int)sizeof(payload)) {
        close(fd);
        return 12;
    }
    ssize_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, payload + sent, (size_t)(n - sent), 0);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            perror("send");
            close(fd);
            return 13;
        }
        sent += w;
    }
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char ack[2048];
    ssize_t got = 0;
    while (got < (ssize_t)sizeof(ack) - 1) {
        ssize_t r = recv(fd, ack + got, (size_t)(sizeof(ack) - 1 - got), 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;
        got += r;
        if (memchr(ack, '\n', (size_t)got))
            break;
    }
    ack[got] = '\0';
    close(fd);
    printf("RESULT=SUCCESS case=%s ACK=%s", case_id, got > 0 ? ack : "(none)");
    if (got == 0 || ack[got - 1] != '\n')
        printf("\n");
    fflush(stdout);

    if (argc == 6) {
        char *next_argv[] = { argv[4], argv[5], argv[2], argv[3], NULL };
        execv(argv[4], next_argv);
        printf("RESULT=FAIL case=%s stage=next-exec errno=%d (%s)\n",
               case_id, errno, strerror(errno));
        fflush(stdout);
        return 14;
    }
    return 0;
}
