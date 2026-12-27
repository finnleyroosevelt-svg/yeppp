#!/usr/bin/env bash
set -Eeuo pipefail
PIN="/sys/fs/bpf/obsidian-spike/v1"
CGROUP="/sys/fs/cgroup/obsidian-spike-test"

if [ -d "$PIN" ]; then
    for f in "$PIN"/link_*; do
        [ -e "$f" ] || continue
        bpftool link detach pinned "$f" 2>/dev/null || true
        rm -f "$f" || true
    done
    for f in "$PIN"/*; do
        [ -e "$f" ] || continue
        rm -f "$f" || true
    done
fi

nft delete table inet obsidian_test 2>/dev/null || true

if [ -d "$CGROUP" ]; then
    rmdir "$CGROUP" 2>/dev/null || true
fi

if [ -d "$PIN" ] && [ -n "$(ls -A "$PIN" 2>/dev/null)" ]; then
    echo "CLEANUP_INCOMPLETE: pins remain in $PIN" >&2
    exit 1
fi
echo "ENFORCEMENT_CLEANUP_OK"
