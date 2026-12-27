/* Same-user ptrace access test. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    FILE *f = fopen("/proc/sys/kernel/yama/ptrace_scope", "r");
    if (f) {
        char line[64] = "";
        if (fgets(line, sizeof(line), f))
            printf("YAMA_PTRACE_SCOPE=%s", line);
        fclose(f);
    } else {
        printf("YAMA_PTRACE_SCOPE=unavailable\n");
    }

    pid_t child = fork();
    if (child == 0) {
        for (;;)
            pause();
    }
    if (child < 0) {
        perror("fork");
        return 2;
    }
    usleep(100000);
    errno = 0;
    long ar = ptrace(PTRACE_ATTACH, child, NULL, NULL);
    int ae = errno;
    printf("PTRACE_ATTACH pid=%ld rc=%ld errno=%d (%s)\n",
           (long)child, ar, ae, ae ? strerror(ae) : "none");
    fflush(stdout);
    if (ar == 0) {
        int st;
        waitpid(child, &st, 0);
        struct user_regs_struct regs;
        errno = 0;
        long gr = ptrace(PTRACE_GETREGS, child, NULL, &regs);
        int ge = errno;
        printf("PTRACE_GETREGS rc=%ld errno=%d (%s) rip=0x%llx\n",
               gr, ge, ge ? strerror(ge) : "none",
               (unsigned long long)regs.rip);
        errno = 0;
        long pk = ptrace(PTRACE_PEEKDATA, child, (void *)regs.rip, NULL);
        int pe = errno;
        printf("PTRACE_PEEKDATA_PC rc=%ld errno=%d (%s) word=0x%lx\n",
               pk, pe, pe ? strerror(pe) : "none", (unsigned long)pk);
        errno = 0;
        long pw = ptrace(PTRACE_POKEDATA, child, (void *)regs.rip,
                         (void *)pk);
        int pwe = errno;
        printf("PTRACE_POKEDATA_PC rc=%ld errno=%d (%s)\n",
               pw, pwe, pwe ? strerror(pwe) : "none");
        fflush(stdout);
        ptrace(PTRACE_DETACH, child, NULL, NULL);
    }
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return 0;
}
