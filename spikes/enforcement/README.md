# Stage 4 enforcement experiment (spike-enforcement)

Experimental application-specific kernel enforcement prototype.
IPv4 TCP only. Not production integration.

## Layout
- bpf/enforcement_tracker.bpf.c: identity capture + cgroup/connect4 enforcement
- bpf/enforcement_event.h: event and policy structures
- src/enforce_loader.c: libbpf loader/controller with pinned objects
- src/test-client.c: test TCP client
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
Scope is fixed to IPv4, TCP, destination 192.0.2.1, port 18080.
nftables backstop: table inet obsidian_test, output chain, socket mark set.

## Mark allocator
Marks are allocated monotonically from reserved range 0x10000000-0x1FFFFFFF.
Allocator state is stored in pinned BPF map "mark_allocator".
Marks are never reused. Exhaustion refuses new approvals.

## Approval sequence
1. Validate identity and policy.
2. Allocate unique mark.
3. Update BPF policy map.
4. Add mark to nftables approved set.
5. Confirm both updates.
6. Report success only after both.
nftables failure rolls back BPF policy.

## Revocation sequence
1. Remove mark from nftables approved set.
2. Confirm nftables deletion.
3. Delete BPF policy entry.
4. Confirm BPF deletion.
5. Report success only after both.

## Expiry
Userspace uses CLOCK_MONOTONIC. BPF uses bpf_ktime_get_ns().
Both represent the same monotonic base and exclude suspended time.
nftables timed set expires independently without the controller.

## Lifecycle
Pinned under /sys/fs/bpf/obsidian-spike/v1/. Controller exit keeps
links/maps. Restart reopens pinned objects. Cleanup script removes
test table, pins, links, maps, cgroup.

## Limitations
See task spec section 11.
