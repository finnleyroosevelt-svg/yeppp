/* Load one BPF probe object and report open/load/verifier status. */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <bpf/libbpf.h>

static int print_fn(enum libbpf_print_level level, const char *fmt, va_list args)
{
    (void)level;
    return vfprintf(stderr, fmt, args);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <probe.bpf.o>\n", argv[0]);
        return 2;
    }
    libbpf_set_print(print_fn);
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    long oerr = libbpf_get_error(obj);
    if (oerr) {
        printf("OPEN_FAIL err=%ld (%s)\n", -oerr, strerror((int)-oerr));
        return 10;
    }
    struct bpf_program *p;
    bpf_object__for_each_program(p, obj)
        bpf_program__set_log_level(p, 1);
    int err = bpf_object__load(obj);
    if (err) {
        printf("LOAD_FAIL err=%d (%s)\n", err, strerror(-err));
        bpf_object__close(obj);
        return 11;
    }
    bpf_object__for_each_program(p, obj)
        printf("LOAD_OK prog=%s type=%d\n",
               bpf_program__name(p), bpf_program__type(p));
    bpf_object__close(obj);
    return 0;
}
