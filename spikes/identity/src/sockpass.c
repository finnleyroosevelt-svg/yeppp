/* Connected socket passed via SCM_RIGHTS from one executable to another. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void exe_path(char *buf, size_t len)
{
    ssize_t r = readlink("/proc/self/exe", buf, len - 1);
    if (r > 0)
        buf[r] = '\0';
    else
        snprintf(buf, len, "unavailable");
}

#ifdef ROLE_SENDER
int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s <ip> <port> <unix-socket> <case>\n", argv[0]);
        return 2;
    }
    const char *ip = argv[1];
    long port = strtol(argv[2], NULL, 10);
    const char *upath = argv[3];
    const char *case_id = argv[4];
    char exe[512];
    exe_path(exe, sizeof(exe));
    printf("SOCK_SENDER pid=%ld case=%s exe=%s\n",
           (long)getpid(), case_id, exe);
    fflush(stdout);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, ip, &dst.sin_addr);
    dst.sin_port = htons((uint16_t)port);
    int tfd = socket(AF_INET, SOCK_STREAM, 0);
    if (tfd < 0 || connect(tfd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        perror("tcp connect");
        return 3;
    }
    char line[1024];
    int n = snprintf(line, sizeof(line),
                     "OBSIDIAN-IDENTITY/1 case=%s-sender client=X pid=%ld "
                     "exe=%s\n", case_id, (long)getpid(), exe);
    (void)send(tfd, line, (size_t)n, 0);
    char ack[256];
    (void)recv(tfd, ack, sizeof(ack), 0);

    int ufd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", upath);
    if (ufd < 0 || connect(ufd, (struct sockaddr *)&un, sizeof(un)) != 0) {
        perror("unix connect");
        return 4;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    char byte = 'F';
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &tfd, sizeof(int));
    if (sendmsg(ufd, &msg, 0) < 0) {
        perror("sendmsg");
        return 5;
    }
    char done = 0;
    (void)recv(ufd, &done, 1, 0);
    close(ufd);
    usleep(300000);
    close(tfd);
    printf("SENDER_DONE case=%s\n", case_id);
    fflush(stdout);
    return 0;
}
#else
int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <unix-socket> <case>\n", argv[0]);
        return 2;
    }
    const char *upath = argv[1];
    const char *case_id = argv[2];
    unlink(upath);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", upath);
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&un, sizeof(un)) != 0 ||
        listen(lfd, 4) != 0) {
        perror("unix listen");
        return 3;
    }
    char exe[512];
    exe_path(exe, sizeof(exe));
    printf("SOCK_RECEIVER_READY pid=%ld case=%s exe=%s\n",
           (long)getpid(), case_id, exe);
    fflush(stdout);

    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) {
        perror("accept");
        return 4;
    }
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    char byte;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    if (recvmsg(cfd, &msg, 0) < 0) {
        perror("recvmsg");
        return 5;
    }
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_type != SCM_RIGHTS) {
        printf("NO_FD_RECEIVED\n");
        return 6;
    }
    int tfd;
    memcpy(&tfd, CMSG_DATA(cmsg), sizeof(int));
    printf("FD_RECEIVED sender_pid=%ld receiver_pid=%ld tcp_fd=%d\n",
           (long)getpid(), (long)getpid(), tfd);
    fflush(stdout);
    char line[1024];
    int n = snprintf(line, sizeof(line),
                     "OBSIDIAN-IDENTITY/1 case=%s-receiver client=Y pid=%ld "
                     "exe=%s via=passed-connected-fd\n",
                     case_id, (long)getpid(), exe);
    ssize_t w = send(tfd, line, (size_t)n, 0);
    printf("Y_SENT_VIA_PASSED_FD bytes=%zd\n", w);
    fflush(stdout);
    char ack[256];
    (void)recv(tfd, ack, sizeof(ack), 0);
    char done = 'D';
    (void)send(cfd, &done, 1, 0);
    close(cfd);
    close(lfd);
    unlink(upath);
    return 0;
}
#endif
