/*
 * Obsidian VM test harness - TCP test client.
 *
 * Built twice: once with -DCLIENT_ID="X" and once with -DCLIENT_ID="Y".
 * Each build is installed as a separate root-owned executable:
 *   /opt/obsidian-test/bin/X
 *   /opt/obsidian-test/bin/Y
 *
 * The client accepts one literal IPv4 address and one TCP port.
 * Exit codes:
 *   0  success (connected, payload acknowledged)
 *   2  usage error
 *   10 connection refused
 *   11 connection timed out (e.g. SYN dropped inside the guest)
 *   12 network/host unreachable
 *   13 other connect error
 *   20 send error
 *   21 acknowledgement error
 */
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

enum {
    RC_OK = 0,
    RC_USAGE = 2,
    RC_CONNECT_REFUSED = 10,
    RC_CONNECT_TIMEOUT = 11,
    RC_NETWORK_UNREACHABLE = 12,
    RC_CONNECT_OTHER = 13,
    RC_SEND_ERROR = 20,
    RC_ACK_ERROR = 21
};

static int connect_rc_for_errno(int e)
{
    switch (e) {
    case ECONNREFUSED:
        return RC_CONNECT_REFUSED;
    case ETIMEDOUT:
        return RC_CONNECT_TIMEOUT;
    case ENETUNREACH:
    case EHOSTUNREACH:
    case EADDRNOTAVAIL:
    case EAFNOSUPPORT:
        return RC_NETWORK_UNREACHABLE;
    default:
        return RC_CONNECT_OTHER;
    }
}

static void executable_path(char *buf, size_t len)
{
    ssize_t r = readlink("/proc/self/exe", buf, len - 1);
    if (r > 0) {
        buf[r] = '\0';
    } else {
        snprintf(buf, len, "/opt/obsidian-test/bin/%s", CLIENT_ID);
    }
}

static int set_nonblocking(int fd, int on)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
}

static void format_sockaddr(const struct sockaddr_in *sa, char *buf, size_t len)
{
    char ip[INET_ADDRSTRLEN] = "unknown";
    inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
    snprintf(buf, len, "%s:%u", ip, (unsigned)ntohs(sa->sin_port));
}

static void print_failure(const char *stage, int err, const char *reason,
                          const char *local, const char *remote)
{
    printf("RESULT=FAIL STAGE=%s ERRNO=%d (%s) LOCAL=%s REMOTE=%s REASON=%s\n",
           stage, err, strerror(err), local, remote, reason);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    if (strcmp(base, CLIENT_ID) != 0) {
        fprintf(stderr,
                "FATAL: executable basename '%s' does not match compiled client ID '%s'\n",
                base, CLIENT_ID);
        return RC_USAGE;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: %s <literal-ipv4> <port>\n", argv[0]);
        return RC_USAGE;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    if (inet_pton(AF_INET, argv[1], &dst.sin_addr) != 1) {
        fprintf(stderr, "FATAL: destination is not a literal IPv4 address: %s\n",
                argv[1]);
        return RC_USAGE;
    }
    char *endp = NULL;
    long port = strtol(argv[2], &endp, 10);
    if (!endp || *endp != '\0' || port < 1 || port > 65535) {
        fprintf(stderr, "FATAL: invalid TCP port: %s\n", argv[2]);
        return RC_USAGE;
    }
    dst.sin_port = htons((uint16_t)port);

    char remote[INET_ADDRSTRLEN + 16];
    format_sockaddr(&dst, remote, sizeof(remote));

    char exe[512];
    executable_path(exe, sizeof(exe));

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    char nonce[96];
    snprintf(nonce, sizeof(nonce), "%lld.%09ld.%ld",
             (long long)ts.tv_sec, ts.tv_nsec, (long)getpid());

    printf("CLIENT=%s EXE=%s REMOTE=%s ACTION=connect\n", CLIENT_ID, exe, remote);
    fflush(stdout);

    char local[INET_ADDRSTRLEN + 16] = "unassigned";
    char peer[INET_ADDRSTRLEN + 16] = "unassigned";

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        int e = errno;
        print_failure("socket", e, "socket-failed", local, remote);
        return connect_rc_for_errno(e);
    }
    if (set_nonblocking(fd, 1) < 0) {
        int e = errno;
        print_failure("fcntl", e, "nonblocking-failed", local, remote);
        close(fd);
        return RC_CONNECT_OTHER;
    }

    int rc = connect(fd, (struct sockaddr *)&dst, sizeof(dst));
    if (rc < 0 && errno != EINPROGRESS) {
        int e = errno;
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        if (getsockname(fd, (struct sockaddr *)&sa, &sl) == 0)
            format_sockaddr(&sa, local, sizeof(local));
        print_failure("connect", e, "connect-failed", local, remote);
        close(fd);
        return connect_rc_for_errno(e);
    }

    if (rc < 0) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int pr;
        do {
            pr = poll(&pfd, 1, 2000);
        } while (pr < 0 && errno == EINTR);

        if (pr == 0) {
            struct sockaddr_in sa;
            socklen_t sl = sizeof(sa);
            if (getsockname(fd, (struct sockaddr *)&sa, &sl) == 0)
                format_sockaddr(&sa, local, sizeof(local));
            print_failure("connect", ETIMEDOUT, "connect-timeout", local, remote);
            close(fd);
            return RC_CONNECT_TIMEOUT;
        }
        if (pr < 0) {
            int e = errno;
            print_failure("poll", e, "poll-failed", local, remote);
            close(fd);
            return RC_CONNECT_OTHER;
        }
        int soerr = 0;
        socklen_t soerr_len = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &soerr_len) < 0)
            soerr = errno;
        if (soerr != 0) {
            struct sockaddr_in sa;
            socklen_t sl = sizeof(sa);
            if (getsockname(fd, (struct sockaddr *)&sa, &sl) == 0)
                format_sockaddr(&sa, local, sizeof(local));
            print_failure("connect", soerr, "connect-failed", local, remote);
            close(fd);
            return connect_rc_for_errno(soerr);
        }
    }

    (void)set_nonblocking(fd, 0);

    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) == 0)
        format_sockaddr(&sa, local, sizeof(local));
    sl = sizeof(sa);
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0)
        format_sockaddr(&sa, peer, sizeof(peer));

    printf("CONNECTED LOCAL=%s REMOTE=%s\n", local, peer);
    fflush(stdout);

    char payload[1024];
    int n = snprintf(payload, sizeof(payload),
                     "OBSIDIAN-VM-TEST/1 client=%s exe=%s pid=%ld nonce=%s\n",
                     CLIENT_ID, exe, (long)getpid(), nonce);
    if (n <= 0 || n >= (int)sizeof(payload)) {
        print_failure("payload", EOVERFLOW, "payload-too-long", local, peer);
        close(fd);
        return RC_USAGE;
    }

    ssize_t sent = 0;
    while (sent < (ssize_t)n) {
        ssize_t w = send(fd, payload + sent, (size_t)(n - sent), 0);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            int e = errno;
            print_failure("send", e, "send-failed", local, peer);
            close(fd);
            return RC_SEND_ERROR;
        }
        sent += w;
    }

    struct timeval tv;
    tv.tv_sec = 3;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char ack[2048];
    ssize_t got = 0;
    while (got < (ssize_t)sizeof(ack) - 1) {
        ssize_t r = recv(fd, ack + got, (size_t)(sizeof(ack) - 1 - got), 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            print_failure("recv", e, "ack-read-failed", local, peer);
            close(fd);
            return RC_ACK_ERROR;
        }
        if (r == 0)
            break;
        got += r;
        if (memchr(ack, '\n', (size_t)got))
            break;
    }
    ack[got] = '\0';

    if (got <= 0 || strstr(ack, "ACK OBSIDIAN-VM-TEST/1") == NULL ||
        strstr(ack, nonce) == NULL) {
        char got_trimmed[512];
        snprintf(got_trimmed, sizeof(got_trimmed), "%.500s", got > 0 ? ack : "<empty>");
        printf("RESULT=FAIL STAGE=ack ERRNO=0 (ACK-NOT-VALID) LOCAL=%s REMOTE=%s REASON=invalid-ack GOT=%s\n",
               local, peer, got_trimmed);
        fflush(stdout);
        close(fd);
        return RC_ACK_ERROR;
    }

    char ack_trimmed[2048];
    snprintf(ack_trimmed, sizeof(ack_trimmed), "%s", ack);
    char *nl = strchr(ack_trimmed, '\n');
    if (nl)
        *nl = '\0';

    printf("RESULT=SUCCESS LOCAL=%s REMOTE=%s BYTES_SENT=%zd PAYLOAD=\"%s\" ACK=\"%s\"\n",
           local, peer, sent, payload, ack_trimmed);
    fflush(stdout);
    close(fd);
    return RC_OK;
}
