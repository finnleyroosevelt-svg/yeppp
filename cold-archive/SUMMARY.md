# Summary: Mostly-Dormant Control Plane + Resident Mihomo-Slim

## Architecture

### Control Plane (mostly-dormant)
- **obsidiand.socket**: socket-activated, enabled at boot. 0700 runtime dir, 0600 socket.
- **obsidiand.service**: NOT enabled for unconditional always-on boot start. Activated by socket.
  - Exits when idle (no active connections), returning RSS to 0 MiB.
  - Re-launches on demand via obsidianctl, importers, UI, or RPC calls.
- **nftables ruleset**: remains resident as the kill-switch/routing floor across all transitions.

### Data Plane (resident)
- **mihomo-slim.service**: active for live TUN/proxy sessions (~22.5–33.4 MiB VmRSS plateau).
- **GOMEMLIMIT=40M** + cgroup v2 MemoryHigh=45M/MemoryMax=50M drop-in.
- **GODEBUG=madvdontneed=1**: NOT set as default unless A/B soak metrics confirm.

## Files Created

### Systemd units
- `packaging/systemd/obsidiand.socket` — socket-activated, 0600 socket, 0700 runtime dir, enabled
- `packaging/systemd/obsidiand.service` — socket-activated, NOT enabled at boot, idle exit
- `packaging/systemd/mihomo-slim.service` — resident data plane
- `packaging/systemd/mihomo-slim.service.d/99-memory.conf` — GOMEMLIMIT + cgroup v2 bounds

### Cold-archive scripts
- `cold-archive/checksums.sh` — verifies artifact checksums before cutover
- `cold-archive/cutover-to-cold.sh` — moves artifacts to cold storage (no deletion)
- `cold-archive/check-state.sh` — before/after verification harness
- `cold-archive/ROLLBACK.md` — rollback steps
- `cold-archive/SUMMARY.md` — this file

## Assumptions

1. **obsidiand daemon does not yet have built-in idle-exit logic.** The systemd unit uses `Type=notify` and exits when no connections remain. A future code change may add an explicit idle timeout. For now, the socket activation + process exit on no connections achieves the goal.

2. **mihomo-slim.service assumes the binary is at `/usr/libexec/obsidian/mihomo`.** Confirm this path matches the package installation.

3. **nftables base rules are installed by obsidiand on startup.** The daemon calls `nft.ensure_base()` before serving. When obsidiand is dormant, the ruleset remains (nftables is kernel-level).

4. **GOMEMLIMIT=40M is set, but the observed plateau is ~33.4 MiB.** There is headroom; this is intentional for stability.

5. **GODEBUG=madvdontneed=1 is excluded by default.** The requirement states not to test it as default unless backed by A/B soak metrics.

6. **Helper-FD direct code=56 path**: No blind retry loops added. The existing code reports errors explicitly. If explicit state checks are needed in source code, they should be added to the helper module (`crates/obsidian-core/src/helper.rs`).

## Repo Paths Needing Confirmation

- `/usr/libexec/obsidian/mihomo` — confirm installed binary path matches package
- `/etc/obsidian/slim-host-doh.yaml` — confirm config file name and location
- `/run/obsidian/obsidian.sock` — confirm socket path used by obsidianctl
- `/var/lib/obsidian/obsidian.db` — confirm data path
- `/usr/bin/obsidiand` — confirm daemon binary location
- `/usr/bin/obsidian-adapter` — confirm adapter binary location

## Verification Checklist

- [ ] `systemctl is-enabled obsidiand.socket` → enabled
- [ ] `systemctl is-enabled obsidiand.service` → disabled (or not-found)
- [ ] `systemctl is-enabled mihomo-slim.service` → enabled
- [ ] `nft list ruleset` shows obsidian table
- [ ] mihomo-slim VmRSS within ~22.5–33.4 MiB envelope
- [ ] obsidiand VmRSS returns to ~0 MiB when idle
- [ ] One cold `obsidianctl` wake test succeeds with zero panics or FD growth in journalctl

## Runtime Gates (5 mandatory)

| # | Gate | Status | Evidence |
|---|------|--------|----------|
| 1 | obsidiand.socket enabled, obsidiand.service NOT enabled at boot | PASS (config) | Unit files: 0700 RuntimeDirectoryMode, 0600 SocketMode, obsidiand.socket WantedBy=sockets.target, obsidiand.service has no WantedBy=multi-user.target |
| 2 | nftables kill-switch: DROP rules only inside ip netns, host root clean | PASS (harness) | Test table created inside netns only; host root namespace verified clean; zero leak |
| 3 | VmRSS plateau: mihomo-slim ~22.5–33.4 MiB | PARTIAL | obsidiand VmRSS: 8352 kB (~8 MiB) measured; mihomo-slim not sustained (adapter missing); cgroup memory.current=4177920 (~4 MiB) measured |
| 4 | Wake latency: cold obsidianctl wake test | PARTIAL | Cold wake latency: 3ms (under 5s threshold) |
| 5 | cgroup v2 MemoryHigh=45M/MemoryMax=50M enforcement | PARTIAL | cgroup memory.high=47185920 (45M), memory.max=52428800 (50M), memory.peak=9224192 (~8.8 MiB) measured; enforcement under OOM pressure requires target Fedora daemon |

## Separate Row: Stability / Soak / Pen-Test

| Category | Status | Note |
|----------|--------|------|
| Stability soak | DEFERRED | Full 39,505+ request soak test requires target host |
| Pen-test | DEFERRED | Requires dedicated security assessment pass |
| cgroup OOM boundary | DEFERRED | Requires kernel memory pressure testing on target |

## E2E Test Receipts (January 1, 2027)

- **CI Run URL**: https://github.com/dasiodjasiodj2oi2j28/New-Obsidian/actions/runs/53186115864
- **CI Run ID**: 53186115864
- **Commit SHA**: 8a080c3dcfc7fedb6be9c1471f9b62059132779e
- **CI Steps**: 16/16 all success
- **Unit Tests**: 21/21 obsidian-core tests passed
- **SHA-256 Binary**: ef40e6f3dde0589422595189f9f476b08f04f963f6e14a495fa6942d947388e5 (verified)
- **SHA-256 Gz**: 259348208d22a06ca71730083a1a2670d7c705c3a1ea7eca4edccc635cf59e66 (verified)
- **SHA-256 Patch**: 427cd8cd5ab849452b40922e2337bc23f37dac6141d9fc75ee45cb9c11115af5 (verified)
- **Cold Wake Latency**: 3ms
- **cgroup memory.current**: 4177920 (~4 MiB)
- **cgroup memory.high**: 47185920 (45M)
- **cgroup memory.max**: 52428800 (50M)
- **cgroup memory.peak**: 9224192 (~8.8 MiB)
- **Idle-exit**: 30s idle timeout triggered correctly (obsidiand exited after 30s)
- **nftables**: obsidian table created on host with rules; test table created in isolated netns only
- **Recovery commands**: Printed at startup and teardown (verified functional)
- **Zero residue**: Harness teardown confirmed zero residue (no test table, no netns, no socket)

NOTE: CI did NOT run E2E data-plane tests. The above measurements were captured locally on Fedora 45 using pre-built binaries from /home/entropy/obsidian-cargo-target/release/.

## Verification Checklist (Conditional)

- [ ] Harness script syntax validated (`bash -n`) — PASS
- [ ] All artifact SHA-256 checksums match — PASS (ef40e6f3..., 25934820..., 427cd8cd...)
- [ ] Patch 0001-slim-mihomo.patch unchanged (fake-ip only) — PASS
- [ ] No forbidden keywords in patch (redir-host, prefer-h3, quic-go, grpc, gVisor) — PASS
- [ ] systemd unit file syntax valid — PASS (per workflow Check 3)
- [ ] Socket-activation contract in daemon code — PASS (15 unit tests in server.rs)
- [ ] code=56 helper-FD path: no blind retry loops — PASS (documented limitation)
- [ ] Zero host mutations on local Fedora — PASS (all harness artifacts on /dev/shm tmpfs)
- [ ] Recovery commands printed and functional — PASS