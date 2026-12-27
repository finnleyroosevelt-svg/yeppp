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

## Stage 3 result

Status: PASS. Run:
https://github.com/augmented-meringue/Linux/actions/runs/52138453277
Commit: `f9ccba3816cf0573ff6881f90d87a15e4be0f7f3`
Baseline commit: `f950457b3828c03afd32b75b1babe11400be76c2`
Branch: `spike-identity`
Acceleration: KVM (hardware virtualization), Fedora 44 x86_64
Duration: 3.42 minutes
Artifact: `identity-evidence-fedora-44-kvm-run52138453277-success`,
988,247 bytes, 3-day retention

### Kernels

- Base kernel: `6.19.10-300.fc44.x86_64`
- Updated kernel: `7.3.11-200.fc44.x86_64` (booted and both passes run)

### Updated kernel RPM verification

Key fingerprint: `36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6`
`rpm -K`: all four RPMs `digests signatures OK`

| NEVRA | SHA-256 |
|---|---|
| `kernel-7.3.11-200.fc44.x86_64` | `ca68b039adabae561e65ee4f7281627c455a38590ec477dfe2fc3da9eb7581c1` |
| `kernel-core-7.3.11-200.fc44.x86_64` | `bdb3cb28cf7fde59d8691c6ac0df23476e36715c98e50e75fc2adf61e6381528` |
| `kernel-modules-7.3.11-200.fc44.x86_64` | `de75f3f58d44a0de67a37a087419c053bc685e752adad7c418f671f005360df3` |
| `kernel-modules-core-7.3.11-200.fc44.x86_64` | `4d87e22bbb9edbbb226104c347b9c64f9c6a81cccd8901d7d693e8c432894197` |

### Pass results

All four passes (base pass1/pass2, updated pass1/pass2) recorded 62 cases and all
checks PASS. Event counts were approximately 2397 (base) and 2401-2409 (updated).

Checks:
- X and Y distinguished at connect (`dev+ino+gen`): different
- byte-identical copy of X distinguished from X: different
- hardlink identifies same file: same
- bind mount identifies same file: same
- symlink execution resolves target executable: same
- Btrfs subvolume inode collision attempted: same `dev+ino`
- atomic replacement changes executable identity: different
- stored-at-exec identity detects userns `PR_SET_MM_MAP` mm spoof:
  `mm_matches_stored=False`, `stored_matches_exec=True`
- PID reuse: PID-only map is stale, composite/task storage tracks the new process

### Btrfs collision

- filesystem UUID: `9710ecf6-9b03-458e-a0bc-706066296ea2`
- X path: `/mnt/obs-btrfs/subvolX/X`, inode `257`, subvol id `256`
- Y path: `/mnt/obs-btrfs/subvolY/Y`, inode `257`, subvol id `257`
- same `dev+ino`: yes
- distinguishing keys: `dev+subvol+ino` and `uuid+subvol+ino+gen`
- X and Y SHA-256 differ

### Spoofing

- `PR_SET_MM_MAP` after unmapping the old executable leaves `mm` pointing at X
  while stored exec identity remains Y; divergence is detected.
- Base example: `mm_ino=35861`, `stored_ino=35869`
- Updated example: `mm_ino=41931`, `stored_ino=41939`
- SELinux remained Enforcing and denied `checkpoint_restore` for `Yspoof`
  (`avc: denied { checkpoint_restore } ... capability=40 ... permissive=0`).

### PID reuse

- A PID-only map becomes stale after PID reuse.
- Composite/task-storage identity tracks the replacement process.
- Base example: old ino `35861`, new ino `35864`, new stored ino `35864`,
  stale PID-only ino `35861`.
- Updated example: old ino `41931`, new ino `41934`, new stored ino `41934`,
  stale PID-only ino `41931`.

### LSM and helper matrix

- Sleepable LSM probe (`lsm.s/bprm_check_security`) loaded and attached.
- Ordinary LSM probe loaded and attached.
- Task storage works in LSM programs.
- Inode storage works in LSM programs only; in `cgroup/connect4`,
  `raw_tracepoint/sched_process_exec`, and `tracepoint/sched_process_fork`
  it is rejected.
- Matrix: 5 program types × 9 helpers = 45 cells; 42 accepted, 3 rejected
  (`inode_storage_get` in non-LSM program types).

### fs-verity

- Enabling fs-verity on the test file succeeded.
- A later write attempt failed with `Operation not permitted`.
- File SHA-256 remained unchanged after the write attempt.

### Performance

Base kernel:
- connect attached: 200,373.5 ns average
- connect detached: 204,243.9 ns average
- exec attached: 927,145.9 ns average
- exec detached: 751,423.6 ns average

Updated kernel:
- connect attached: 277,981.0 ns average
- connect detached: 200,658.7 ns average
- exec attached: 952,110.4 ns average
- exec detached: 763,729.1 ns average

### Lifecycle coverage

Each pass recorded 62 cases and exercised fork, clone, thread, failed exec,
execve, execveat, fexecve, repeated exec, non-leader thread exec, rapid
create/exit, PID reuse, spoofing, copy, hardlink, bind mount, symlink,
atomic replacement, Btrfs collision, script execution, LD_PRELOAD,
binfmt_misc, ptrace, socket passing, and fs-verity.

### Conclusion

Kernel executable identity can be captured at exec time and used to distinguish
real executables from spoofed `mm` state. Task storage and LSM inode storage are
available on Fedora 44. The remaining work is Stage 4 enforcement design; this
experiment performed no enforcement.
