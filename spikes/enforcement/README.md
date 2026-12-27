# Stage 4 enforcement experiment (spike-enforcement)

Experimental application-specific kernel enforcement prototype.
IPv4 TCP only. Not production integration.

## Layout
- bpf/enforcement_tracker.bpf.c: identity capture + cgroup/connect4 enforcement
- bpf/enforcement_event.h: event and policy structures
- src/enforce_loader.c: libbpf loader/controller with pinned objects
- scripts/: guest build/run/cleanup/nftables helpers
- config/kernel-update.lock.json: pinned updated kernel

## Identity
Primary identity: current->mm->exe_file captured at sched_process_exec.
Candidate identity: filesystem UUID + Btrfs subvol ID + inode + generation.
Task storage used for process identity; propagated on fork via tp_btf fork.
Fail closed if identity unavailable.

## Policy map
BPF hash map keyed by executable identity.
Value: allow, socket mark, expiry (ktime), generation, version.

## Enforcement
cgroup/connect4: retrieve recorded identity, validate, lookup policy,
check generation and expiry, set SO_MARK via bpf_setsockopt, return verdict.
nftables backstop: table inet obsidian_test, output chain, socket mark set.

## Lifecycle
Pinned under /sys/fs/bpf/obsidian-spike/v1/. Controller exit keeps
links/maps. Restart reopens pinned objects. Cleanup script removes
test table, pins, links, cgroup.

## Limitations
See task spec section 11.
