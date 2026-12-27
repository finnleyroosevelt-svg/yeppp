# Stage 3 — Kernel executable identity feasibility experiment

This directory contains an isolated, observation-only feasibility experiment.
It does not change Obsidian production code, enforce network policy, mark
sockets, or modify nftables.

## Scope

- Fedora 44 x86_64 only. No Fedora 45 job exists.
- One GitHub Actions workflow (`.github/workflows/identity-spike.yml`) runs on
  `spike-identity` pushes and `workflow_dispatch`.
- All compilation and kernel experiments happen inside one real Fedora 44 KVM
  guest booted from the existing pinned cloud image
  (`tests/vm/images/fedora-44.lock.json`).
- A second kernel is installed from pinned official Fedora 44 update RPMs
  (`config/kernel-update.lock.json`, `kernel-7.3.11-200.fc44.x86_64`), verified
  by SHA-256 and OpenPGP RPM signature, then booted for a second pair of passes.
- Two complete experiment passes run on each kernel inside the same job.
- SELinux stays Enforcing. No container, mock or TCG fallback is used unless
  the committed acceleration file selects it.
- Btrfs tests use a separate disposable 1 GiB virtio disk (`/dev/vdb`), never
  the guest root filesystem.

## Layout

- `bpf/identity_tracker.bpf.c` — observation-only CO-RE programs:
  `raw_tracepoint/sched_process_exec`, `raw_tracepoint/sched_process_fork`
  (state inheritance), `tracepoint/sched_process_fork`,
  `tracepoint/sched_process_exit`, and `cgroup/connect4` (map-only and
  task-BTF variants; returns 1 = allow).
- `bpf/lsm_probe.bpf.c` — optional `lsm/bprm_check_security` probe.
- `bpf/helper_probe.bpf.c` — template compiled separately for each
  (program type, helper) matrix cell.
- `src/observer.c` — libbpf loader and ring-buffer JSONL event logger.
- `src/idclient.c` — dynamic test client built as X and Y.
- `src/lifecycle.c` — fork, clone, thread, failed exec, execve, execveat,
  fexecve, repeated exec, non-leader thread exec, rapid create/exit.
- `src/pid_reuse.c` — same-PID reuse with composite key vs PID-only map.
- `src/prctl_spoof.c` — `PR_SET_MM_EXE_FILE`, `PR_SET_MM_MAP` (exe_fd set and
  unset), user namespace capability attempts; installed as separate `Yspoof`.
- `src/ptrace_test.c`, `src/sockpass.c`, `src/ldpreload_evil.c`,
  `src/bench.c` — security boundary and timing probes.
- `scripts/guest-prepare.sh`, `guest-build.sh`, `helper-matrix.sh`,
  `guest-run-pass.sh`, `guest-install-updated-kernel.sh`,
  `run-identity-vm.sh`, `analyze.py`, `peer_server.py` — guest and runner
  orchestration.
- `config/kernel-update.lock.json` — pinned updated kernel NEVRAs, URLs and
  SHA-256 values.

## Running

Push to `spike-identity` or run the workflow manually. The workflow uploads
small 3-day artifacts only; VM disks and RPMs are not uploaded.

## What is deliberately not implemented

No enforcement, socket marking, allow/deny decisions, nftables application
rules, daemon integration, CLI/UI changes, production eBPF loading, RPM
changes or SELinux policy changes. This is evidence gathering only.
