/*
 * Obsidian VM test harness - TCP peer server.
 *
 * Runs inside the dedicated "obs-peer" network namespace on the runner.
 * Binds one fixed literal IPv4 address and port (192.0.2.1:18080).
 * Logs every accepted connection, the client identifier and the payload,
 * then sends "ACK <payload>\n" back to the client.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <literal-bind-ipv4> <port>\n", argv[0]);
        return 2;
    }

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, argv[1], &bind_addr.sin_addr) != 1) {
        fprintf(stderr, "FATAL: bind address is not a literal IPv4 address: %s\n",
                argv[1]);
        return 2;
    }
    char *endp = NULL;
    long port = strtol(argv[2], &endp, 10);
    if (!endp || *endp != '\0' || port < 1 || port > 65535) {
        fprintf(stderr, "FATAL: invalid TCP port: %s\n", argv[2]);
        return 2;
    }
    bind_addr.sin_port = htons((uint16_t)port);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* interrupt accept() */
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(lfd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        perror("bind");
        close(lfd);
        return 1;
    }
    if (listen(lfd, 16) < 0) {
        perror("listen");
        close(lfd);
        return 1;
    }

    char localbuf[INET_ADDRSTRLEN + 16];
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &bind_addr.sin_addr, ip, sizeof(ip));
    snprintf(localbuf, sizeof(localbuf), "%s:%u", ip, (unsigned)ntohs(bind_addr.sin_port));
    printf("LISTEN %s\n", localbuf);
    fflush(stdout);

    while (!stop_requested) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        int cfd = accept(lfd, (struct sockaddr *)&peer, &peer_len);
        if (cfd < 0) {
            if (errno == EINTR) {
                if (stop_requested)
                    break;
                continue;
            }
            perror("accept");
            continue;
        }

        char peerbuf[INET_ADDRSTRLEN + 16];
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
        snprintf(peerbuf, sizeof(peerbuf), "%s:%u", ip,
                 (unsigned)ntohs(peer.sin_port));

        struct timeval tv;
        tv.tv_sec = 3;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        char buf[4096];
        ssize_t n = 0;
        while (n < (ssize_t)sizeof(buf) - 1) {
            ssize_t r = recv(cfd, buf + n, (size_t)(sizeof(buf) - 1 - n), 0);
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (r == 0)
                break;
            n += r;
            if (memchr(buf, '\n', (size_t)n))
                break;
        }
        buf[n] = '\0';
        char *nl = strchr(buf, '\n');
        if (nl)
            *nl = '\0';

        int valid = strncmp(buf, "OBSIDIAN-VM-TEST/1 ", 19) == 0 ? 1 : 0;

        char client[32] = "UNKNOWN";
        char exe[512] = "";
        char nonce[128] = "";
        const char *p = strstr(buf, "client=");
        if (p)
            sscanf(p + 7, "%31[A-Za-z0-9_-]", client);
        p = strstr(buf, "exe=");
        if (p)
            sscanf(p + 4, "%511s", exe);
        p = strstr(buf, "nonce=");
        if (p)
            sscanf(p + 6, "%127s", nonce);

        printf("ACCEPTED peer=%s local=%s client=%s exe=%s nonce=%s valid=%d payload=\"%s\"\n",
               peerbuf, localbuf, client, exe, nonce, valid, buf);
        fflush(stdout);

        char ack[4300];
        int ack_len = snprintf(ack, sizeof(ack), "ACK %s\n", buf);
        if (ack_len > 0)
            (void)send(cfd, ack, (size_t)ack_len, MSG_NOSIGNAL);

        close(cfd);
    }

    close(lfd);
    printf("STOPPED\n");
    fflush(stdout);
    return 0;
}
