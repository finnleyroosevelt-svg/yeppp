# Fedora VM test harness

This directory contains the Stage 2 VM testing environment for Obsidian Linux.
It runs only in GitHub Actions on a disposable `ubuntu-24.04` x86_64 runner.
It boots real Fedora 44 and Fedora 45 cloud guests with QEMU. It does not use
containers, mocks or simulated VMs for kernel networking evidence.

No Obsidian product code is changed by this harness.

## Files

- `.github/workflows/vm-test.yml` - GitHub Actions workflow (push to `vm-test-harness`).
- `tests/vm/config/acceleration.env` - committed `QEMU_ACCEL` selection (`kvm` or `tcg`).
- `tests/vm/images/fedora-44.lock.json` - pinned Fedora 44 image URL, version, SHA-256 and signing key fingerprint.
- `tests/vm/images/fedora-45.lock.json` - pinned Fedora 45 image URL, version, SHA-256 and signing key fingerprint.
- `tests/vm/keys/fedora-44-primary.asc` - pinned Fedora 44 primary public key.
- `tests/vm/keys/fedora-45-primary.asc` - pinned Fedora 45 primary public key.
- `tests/vm/src/test-client.c` - tiny TCP client built twice (X and Y).
- `tests/vm/src/test-server.c` - TCP peer server run inside the peer namespace.
- `tests/vm/scripts/host-preflight.sh` - KVM/CPU/QEMU preflight and acceleration probe.
- `tests/vm/scripts/verify-image.sh` - image download, key fingerprint, GPG signature and SHA-256 checks.
- `tests/vm/scripts/build-binaries.sh` - builds X, Y and the peer server.
- `tests/vm/scripts/setup-network.sh` - creates the TAP, bridge, veth pair and peer namespace.
- `tests/vm/scripts/guest-diagnostics.sh` - guest release/kernel/SELinux/eBPF diagnostics.
- `tests/vm/scripts/run-vm-test.sh` - boots the guest and runs Controls A, B and C.
- `tests/vm/scripts/assertions.sh` - assertion helpers (a failed assertion exits non-zero).

## Acceleration configuration

The workflow reads **only** `tests/vm/config/acceleration.env`. It never changes
mode automatically. Allowed values:

- `QEMU_ACCEL=kvm` - hardware virtualization. If `/dev/kvm` is missing, not
  accessible, or QEMU cannot use KVM, the job fails with the exact error. No
  fallback to TCG occurs.
- `QEMU_ACCEL=tcg` - software emulation. Results are labelled TCG and must not
  be read as KVM results or used for performance numbers.

To enable TCG, change that file in a commit. Do not select acceleration with a
workflow input, environment override or automatic fallback.

## Network topology

Host side (GitHub runner, created by `scripts/setup-network.sh`):

| Item | Value |
|---|---|
| Bridge | `obsbr0`, MAC `52:54:00:12:34:ff` |
| QEMU TAP (host-side) | `tap-obs0`, MAC `52:54:00:12:34:00` |
| Host veth end | `veth-obs-host`, MAC `52:54:00:12:34:01` |
| Peer namespace | `obs-peer` |
| Peer namespace interface | `veth-obs-peer`, MAC `52:54:00:12:34:02`, IP `192.0.2.1/24` |
| Peer TCP server | `192.0.2.1:18080` (literal IPv4, no DNS) |
| External packet capture | `tcpdump` on host TAP `tap-obs0`, filter `host 192.0.2.10 and host 192.0.2.1 and tcp port 18080` |

Guest side:

| NIC | MAC | Address | Purpose |
|---|---|---|---|
| Management | `52:54:00:aa:bb:01` | DHCP via QEMU user-mode NIC (10.0.2.15) | SSH control only |
| Test | `52:54:00:12:34:10` | `192.0.2.10/24` static, no default route | Test data path only |

- Guest IP: `192.0.2.10`.
- Peer IP: `192.0.2.1`.
- Gateway: `192.0.2.1` is the on-link gateway for the test subnet; the guest
  test NIC installs no default route. The management NIC holds the default route
  through QEMU user-mode networking.
- Routing: guest connected route `192.0.2.0/24` through the test NIC.
- Test destination: `192.0.2.1`, TCP port `18080`.
- Guest test interface Linux name is resolved at run time by MAC address
  `52:54:00:12:34:10` (and by IP `192.0.2.10`), then recorded in
  `env/guest-network.txt` and `env/guest-diagnostics.txt`.

Management traffic (SSH) uses the QEMU user-mode NIC and never enters the
bridge, TAP, peer namespace or capture filter.

## Image verification

`scripts/verify-image.sh` downloads the exact pinned image and signed CHECKSUM
from `download.fedoraproject.org`, then checks:

1. The pinned key file fingerprint equals the lock file fingerprint.
2. That fingerprint exists in the official `https://fedoraproject.org/fedora.gpg` keyring.
3. The CHECKSUM OpenPGP signature is GOOD and was made by that exact key.
4. The pinned SHA-256 equals the value in the signed CHECKSUM file.
5. The downloaded image SHA-256 equals the pinned value and its size matches.

The lock files record the fingerprint's trusted source
(`https://fedoraproject.org/security`). Any failure stops the job. There is no
fallback image and no "use latest" path.

## Test applications X and Y

- `/opt/obsidian-test/bin/X` and `/opt/obsidian-test/bin/Y` are distinct
  root-owned files (`root:root`, mode `0755`), not writable by the test user.
- Both run under the same unprivileged local user `obsidian-test` (uid 1501).
- Both connect to the literal IPv4 destination `192.0.2.1` port `18080`.
- The client sends `OBSIDIAN-VM-TEST/1 client=X|Y exe=... pid=... nonce=...`.
- Exit codes: `0` success, `10` refused, `11` connect timeout, `12`
  network/host unreachable, `13` other connect error, `20` send error,
  `21` acknowledgement error, `2` usage error.
- X and Y run concurrently.

## Test-only nftables controls

A dedicated table `inet obsidian_test` is created inside the disposable guest.
It has one output chain with policy `accept`. Fedora's normal ruleset is not
flushed or changed, and the management interface is not matched.

- Control A - no filter: X and Y both connect (exit 0); peer server records
  both; external TAP capture shows SYN and payload for both.
- Control B - filter enabled: `ip daddr 192.0.2.1 tcp dport 18080 counter drop`
  is added to `obsidian_test output`. X and Y both time out (exit 11); external
  TAP capture has zero test packets and zero SYN from the guest; peer server
  records zero accepted connections; the nftables drop counter is greater than 0.
- Control C - filter removed: only that rule is deleted by handle. X and Y both
  connect again; peer server and external TAP capture confirm both.

Control B requires positive Controls A and C to pass. A failed positive control
is reported as an environment failure, not as a firewall block.

## Artifacts

Each job uploads `artifacts/vm-fedora-<44|45>/` with retention 3 days:

- `env/`: host preflight (CPU, `/dev/kvm`, QEMU version, accel), image
  verification, guest diagnostics, guest kernel/release, network state,
  test binary metadata, QEMU command/stderr/console.
- `controls/A|B|C/`: nftables rulesets before/after, peer server log, external
  packet capture `.pcap` and decoded text, client X/Y stdout/stderr/exit codes,
  drop rule handle evidence for Control C.
- `result.json`, `summary.txt`, `test-run.log`.

Artifact names include Fedora release, acceleration mode, run ID and job
status. Full VM disk images and RPM artifacts are never uploaded.

## Deliberate failure check

The harness must fail when an assertion is wrong. One assertion in
`scripts/run-vm-test.sh` can be temporarily inverted in a commit on
`vm-test-harness`; the workflow run must fail visibly. The assertion is then
restored in a later commit. `continue-on-error` is not used.

## Guest diagnostics recorded

- Fedora release and architecture, kernel version.
- QEMU version and acceleration mode (host preflight).
- CPU count, memory, SELinux status (must be Enforcing).
- `/sys/kernel/btf/vmlinux` availability, cgroup version and cgroup v2.
- bpffs kernel support and mount state, bpftool availability and
  `bpftool feature probe` output.
- Network links, addresses, routes and test interface.

These diagnostics show eBPF readiness only. No eBPF enforcement is implemented
or claimed here.
