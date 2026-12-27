#!/usr/bin/env bash
set -Eeuo pipefail
REPO="${1:?usage: guest-build.sh <repo-root> <build-dir>}"
BUILD="${2:?usage: guest-build.sh <repo-root> <build-dir>}"
SRC="$REPO/spikes/bpf-lsm"
mkdir -p "$BUILD"
test -r /sys/kernel/btf/vmlinux
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$BUILD/vmlinux.h"

BPF_CFLAGS=(-g -O2 -target bpf -D__TARGET_ARCH_x86 -I"$BUILD" -I"$SRC/bpf")
clang "${BPF_CFLAGS[@]}" -c "$SRC/bpf/bpf_lsm_tracker.bpf.c" -o "$BUILD/bpf_lsm_tracker.bpf.o"

gcc -O2 -Wall -Wextra -I"$SRC/bpf" "$SRC/src/bpf_lsm_loader.c" -o "$BUILD/bpf_lsm_loader" -lbpf -lelf -lz

gcc -O2 -Wall -Wextra -Werror -DCLIENT_ID='"X"' "$REPO/spikes/enforcement/src/test-client.c" -o "$BUILD/X"
gcc -O2 -Wall -Wextra -Werror -DCLIENT_ID='"Y"' "$REPO/spikes/enforcement/src/test-client.c" -o "$BUILD/Y"

install -m 0644 "$BUILD/bpf_lsm_tracker.bpf.o" /opt/obsidian-lsm-enforcement/bpf_lsm_tracker.bpf.o
install -m 0755 "$BUILD/bpf_lsm_loader" /opt/obsidian-lsm-enforcement/bpf_lsm_loader
ln -sf /opt/obsidian-lsm-enforcement/bpf_lsm_loader /usr/local/bin/bpf_lsm_loader

echo "GUEST_BUILD_OK kernel=$(uname -r)"
ls -l "$BUILD"
