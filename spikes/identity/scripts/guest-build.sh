#!/usr/bin/env bash
# Compile the CO-RE eBPF programs and userspace test utilities INSIDE the
# disposable Fedora 44 guest against the running guest kernel BTF.
set -Eeuo pipefail
REPO="${1:?usage: guest-build.sh <repo-root> <build-dir>}"
BUILD="${2:?usage: guest-build.sh <repo-root> <build-dir>}"
SRC="$REPO/spikes/identity"
mkdir -p "$BUILD"

echo "=== Guest build: kernel=$(uname -r) build=$BUILD ==="
echo "--- Generating vmlinux.h from guest BTF ---"
test -r /sys/kernel/btf/vmlinux
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$BUILD/vmlinux.h"
echo "vmlinux.h bytes=$(stat -c %s "$BUILD/vmlinux.h")"

BPF_CFLAGS=(
    -g -O2 -target bpf -D__TARGET_ARCH_x86
    -I"$BUILD" -I"$SRC/bpf"
    -I/usr/include -I/usr/include/x86_64-linux-gnu
)

echo "--- Compiling identity_tracker.bpf.c ---"
clang "${BPF_CFLAGS[@]}" -c "$SRC/bpf/identity_tracker.bpf.c" \
    -o "$BUILD/identity_tracker.bpf.o"
echo "--- Compiling lsm_probe.bpf.c ---"
clang "${BPF_CFLAGS[@]}" -c "$SRC/bpf/lsm_probe.bpf.c" \
    -o "$BUILD/lsm_probe.bpf.o"

echo "--- Compiling userspace tools ---"
gcc -O2 -Wall -Wextra -Werror "$SRC/src/observer.c" \
    -o "$BUILD/observer" -lbpf -lelf -lz
gcc -O2 -Wall -Wextra -Werror "$SRC/src/probe_load.c" \
    -o "$BUILD/probe_load" -lbpf -lelf -lz
gcc -O2 -Wall -Wextra -Werror -DCLIENT_ID='"X"' "$SRC/src/idclient.c" \
    -o "$BUILD/X"
gcc -O2 -Wall -Wextra -Werror -DCLIENT_ID='"Y"' "$SRC/src/idclient.c" \
    -o "$BUILD/Y"
gcc -O2 -Wall -Wextra -Werror -pthread "$SRC/src/lifecycle.c" \
    -o "$BUILD/lifecycle"
gcc -O2 -Wall -Wextra -Werror "$SRC/src/pid_reuse.c" \
    -o "$BUILD/pid_reuse"
gcc -shared -fPIC -O2 -Wall -Wextra -Werror "$SRC/src/spoof_helper.c" \
    -o "$BUILD/libspoof.so"
gcc -O2 -Wall -Wextra -Werror "$SRC/src/prctl_spoof.c" \
    -o "$BUILD/prctl_spoof" -ldl
gcc -O2 -Wall -Wextra -Werror "$SRC/src/ptrace_test.c" \
    -o "$BUILD/ptrace_test"
gcc -O2 -Wall -Wextra -Werror -DROLE_SENDER "$SRC/src/sockpass.c" \
    -o "$BUILD/sock_sender"
gcc -O2 -Wall -Wextra -Werror "$SRC/src/sockpass.c" \
    -o "$BUILD/sock_receiver"
gcc -O2 -Wall -Wextra -Werror "$SRC/src/bench.c" \
    -o "$BUILD/bench"
gcc -shared -fPIC -O2 -Wall -Wextra -Werror "$SRC/src/ldpreload_evil.c" \
    -o "$BUILD/libevil.so"
chmod 0755 "$BUILD"/* 2>/dev/null || true
chmod 0644 "$BUILD/libevil.so" "$BUILD/libspoof.so" "$BUILD"/*.bpf.o "$BUILD/vmlinux.h"
echo "--- Built files ---"
ls -l "$BUILD"
file "$BUILD/identity_tracker.bpf.o" "$BUILD/lsm_probe.bpf.o" "$BUILD/X"
sha256sum "$BUILD/identity_tracker.bpf.o" "$BUILD/lsm_probe.bpf.o" \
    "$BUILD/observer" "$BUILD/X" "$BUILD/Y"
echo "GUEST_BUILD_OK kernel=$(uname -r)"
