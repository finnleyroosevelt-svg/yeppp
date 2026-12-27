#!/usr/bin/env bash
set -Eeuo pipefail
REPO="${1:?usage: guest-build.sh <repo-root> <build-dir>}"
BUILD="${2:?usage: guest-build.sh <repo-root> <build-dir>}"
SRC="$REPO/spikes/enforcement"
mkdir -p "$BUILD"
test -r /sys/kernel/btf/vmlinux
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$BUILD/vmlinux.h"

BPF_CFLAGS=(-g -O2 -target bpf -D__TARGET_ARCH_x86 -I"$BUILD" -I"$SRC/bpf")
clang "${BPF_CFLAGS[@]}" -c "$SRC/bpf/enforcement_tracker.bpf.c" -o "$BUILD/enforcement_tracker.bpf.o"

gcc -O2 -Wall -Wextra -I"$SRC/bpf" "$SRC/src/enforce_loader.c" -o "$BUILD/enforce_loader" -lbpf -lelf -lz

gcc -O2 -Wall -Wextra -Werror -DCLIENT_ID='"X"' "$REPO/tests/vm/src/test-client.c" -o "$BUILD/X"
gcc -O2 -Wall -Wextra -Werror -DCLIENT_ID='"Y"' "$REPO/tests/vm/src/test-client.c" -o "$BUILD/Y"

install -m 0644 "$BUILD/enforcement_tracker.bpf.o" /opt/obsidian-enforcement/enforcement_tracker.bpf.o
install -m 0755 "$BUILD/enforce_loader" /opt/obsidian-enforcement/enforce_loader
# symlink build tool into PATH-friendly location
ln -sf /opt/obsidian-enforcement/enforce_loader /usr/local/bin/enforce_loader

echo "GUEST_BUILD_OK kernel=$(uname -r)"
ls -l "$BUILD"
