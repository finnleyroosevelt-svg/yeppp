# Rollback Steps: Mostly-Dormant Control Plane + Resident Mihomo-Slim

## If the new architecture fails

### 1. Revert systemd unit changes
- Remove the new unit files:
  - `rm /etc/systemd/system/obsidiand.socket`
  - `rm /etc/systemd/system/obsidiand.service`
  - `rm /etc/systemd/system/mihomo-slim.service`
  - `rm -rf /etc/systemd/system/mihomo-slim.service.d/`
- Restore the original `obsidian.service` from `packaging/systemd/obsidian.service`
- Reload systemd: `systemctl daemon-reload`

### 2. Restore mihomo-slim service
- Re-enable the original mihomo-slim service if it was stopped.
- Verify `systemctl status mihomo-slim.service` shows active.

### 3. Restore firewall kill-switch
- Run `nft list ruleset` to confirm the base obsidian table is still present.
- If missing: run the daemon once to re-install base rules, then stop it.
  - The daemon calls `nft.ensure_base()` on startup; this restores the fail-closed table.

### 4. Restore artifacts from cold archive
- Copy binary and patch back from the latest cold-archive timestamp directory:
  ```
  cp -a /home/entropy/obsidian-slim-export/cold-archive/cold/<TIMESTAMP>/binary/mihomo-slim \
        /home/entropy/obsidian-slim-export/binary/mihomo-slim
  cp -a /home/entropy/obsidian-slim-export/cold-archive/cold/<TIMESTAMP>/patch/0001-slim-mihomo.patch \
        /home/entropy/obsidian-slim-export/patch/0001-slim-mihomo.patch
  ```
- Verify checksums: `bash /home/entropy/obsidian-slim-export/cold-archive/checksums.sh`

### 5. Verify git state
- The audited repo (commit a7cdb6e) is unchanged. No git history was modified.
- `git status --short` should be empty in `/home/entropy/Downloads/Unhackable`.

### 6. Confirm TUN sessions survive
- Check that active TUN sessions are not disrupted by the rollback.
- Verify `mihomo-slim.service` is active and VmRSS is within the ~22.5–33.4 MiB envelope.
## CI vs. manual live cutover

### What CI can verify (GitHub Actions, ephemeral runner)
- SHA-256 checksums of binary, gz, and patch.
- systemd unit syntax via `systemd-analyze verify`.
- Socket unit has 0700 runtime dir and 0600 socket.
- obsidiand.service is NOT enabled at boot (no WantedBy=multi-user.target).
- Memory bounds: GOMEMLIMIT=40M, MemoryHigh=45M, MemoryMax=50M.
- No GODEBUG=madvdontneed=1 as default.
- Socket-activation support (LISTEN_FDS/LISTEN_PID) in daemon code.
- Idle-exit timeout present in run_server.
- Patch immutability (no forbidden keywords restored).
- No blind retry loops on helper-FD code=56 path.

### What CI cannot prove (requires manual live cutover)
- Real kernel nftables kill-switch behavior under traffic.
- Live TUN routing and session survival during obsidiand idle-exit.
- Real VmRSS plateau (~22.5-33.4 MiB) under active browsing/soak.
- Actual socket-activation wake latency on first obsidianctl call.
- cgroup v2 MemoryHigh/MemoryMax enforcement under OOM pressure.

### Manual live cutover procedure
1. Run on the target Fedora host as root (never on a dev laptop with active TUN).
2. Follow cold-archive/SUMMARY.md architecture steps.
3. Capture before/after with cold-archive/check-state.sh.
4. Verify: obsidiand.socket enabled, obsidiand.service disabled, mihomo-slim.service active.
5. Confirm nft obsidian table present, VmRSS within envelope, zero panics in journalctl.
6. If any check fails, follow the rollback steps above and consult SUMMARY.md.
