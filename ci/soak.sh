#!/usr/bin/env bash
# Lightweight, timeout-bounded CLI soak. Runs inside fedora:latest.
# No root, no nft, no network. Logs RSS and FD samples from /proc.
set -u
OBS=/dist/bin/obsidian
START=$(date +%s)
ITER=0; MAX_RSS=0; MAX_FD=0; FAIL=0
while [ $(( $(date +%s) - START )) -lt 10 ]; do
  for arg in --version --help; do
    timeout 5 "$OBS" "$arg" >/dev/null 2>&1 || FAIL=$((FAIL+1))
    "$OBS" "$arg" >/dev/null 2>&1 &
    p=$!
    while [ -d "/proc/$p" ]; do
      if [ -r "/proc/$p/status" ]; then
        rss=$(awk '/^VmRSS:/{print $2}' "/proc/$p/status" 2>/dev/null || echo 0)
        fds=(/proc/$p/fd/*)
        fd=${#fds[@]}
        [ "${rss:-0}" -gt "$MAX_RSS" ] && MAX_RSS=$rss
        [ "${fd:-0}" -gt "$MAX_FD" ] && MAX_FD=$fd
      fi
    done
    wait "$p" 2>/dev/null || true
    ITER=$((ITER+1))
  done
done
echo "iterations=$ITER"
echo "cli_failures=$FAIL"
echo "max_rss_kb=$MAX_RSS"
echo "max_fd=$MAX_FD"
echo "duration_s=$(( $(date +%s) - START ))"
