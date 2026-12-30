# Obsidian Linux: Mihomo Compatibility Matrix

Obsidian Linux uses unmodified upstream Mihomo v1.19.36 as its only networking
engine, supervised by `obsidian-adapter` and authorized by `obsidiand`. The
legacy first-party networking engine is removed; there is no fallback engine.

`obsidianctl compatibility` returns the same matrix from the adapter. Entries
marked `partial` have explicit limits; entries marked `unsupported` are rejected
or removed rather than fabricated. Runtime validation runs on GitHub-hosted
Fedora 45 container infrastructure; see Actions run results for the latest
pass/fail/BLOCKED status.

## Protocols and transport (executed by Mihomo)

| Feature | Status | Notes |
|---|---|---|
| Shadowsocks (TCP, UDP) | full | Real TCP/UDP (and IPv6) traffic through Mihomo TUN against an independent test peer |
| VLESS (TCP, UDP) | full | Real TCP/UDP traffic through Mihomo TUN against an independent test peer |
| VMess AEAD (TCP, UDP) | full | Real TCP/UDP traffic through Mihomo TUN against an independent test peer |
| IPv4 and IPv6 destinations | full | IPv4 and IPv6 fake-IP / DNS hijack and traffic path verified where runner kernel supports it |
| Domain-based destinations | full | Mihomo DNS/fake-IP maps domain targets into the proxy path; DOMAIN rules match |
| TLS/WebSocket/gRPC/Reality/Vision and other Mihomo transports | full | Passed through to pinned Mihomo; profile validation uses `mihomo -t` |

## Profiles, subscriptions and activation

| Feature | Status | Notes |
|---|---|---|
| Canonical YAML import/export | full | Exact original YAML stored and exported; not reduced to a custom schema |
| Validation | full | Structural/security validation plus authoritative `mihomo -t`; missing file provider assets rejected |
| Security-conflicting directives | full | Explicitly rejected: inbound ports/listeners/tunnels, `allow-lan`, `external-controller*`, `secret`, UI/DoH servers, transparent proxy, iptables/tuic inbounds, TUN auto-redirect/GSO/file-descriptor/stack/auto-update conflicts, DNS external listener |
| Multiple profiles and atomic persistence | full | Per-profile JSON mode 0600, atomic temp + fsync + rename, original YAML preserved |
| Activation and last-known-good | full | Validation before activation; failed activation restores previous active profile/config and previous runtime process |
| Subscription import/update | full | Single Obsidian fetch path with public-IP-only SSRF checks, pinned DNS resolution, redirect validation, size cap, URL redaction; transactional profile update with activation rollback |
| Proxy/rule providers | full | Passed to Mihomo; file providers require absolute existing paths; HTTP(S) providers URL-validated; update via Mihomo provider API |
| `geo-auto-update: true` | unsupported | Rejected; update databases with package management |

## Groups, selection, latency and routing

| Feature | Status | Notes |
|---|---|---|
| Proxy groups (`select`, `url-test`, `fallback`, `load-balance`) | full | Executed by Mihomo |
| Group-specific selection | full | `ProxySelect { group, proxy }` / `ProxyGroupSelect` map to `PUT /proxies/{group}` |
| Latency testing | full | Mihomo proxy/group delay endpoints with real HTTP target |
| Rules and precedence | full | DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, CIDR, port, protocol, RULE-SET, MATCH executed by Mihomo |
| DIRECT, PROXY, REJECT | full | Mihomo built-in policies; REJECT verified by failed real traffic probe |
| RoutingTest traffic probe | partial | Requires active helper TUN; opens real TCP flow and reports matched rule/chains from `/connections`; very short-lived REJECT/flows may not be observable and return `NO_TRAFFIC`, never a fabricated decision |
| RoutingValidate | full | Re-runs profile validation (`mihomo -t`) for active profile |

## DNS

| Feature | Status | Notes |
|---|---|---|
| DNS forwarding and caching | full | Mihomo resolver with configured upstreams; internal listener only; cache flush via `DnsCacheClear`; cache behavior verified with independent mock DNS |
| IPv4/IPv6 DNS behavior | full | A and AAAA queries through Mihomo controller/DNS hijack; fake-IP and redir-host modes |
| No public default resolvers | full | Runtime generation explicitly sets DNS defaults; requires explicit `default-nameserver` or IP-literal nameservers when enabled |
| DNS cache enumeration | unsupported | Removed: pinned Mihomo exposes flush (`POST /cache/dns/flush`) but no reliable cache listing endpoint |

## TUN and security

| Feature | Status | Notes |
|---|---|---|
| Helper-owned TUN | full | Daemon helper creates/configures TUN, addresses, MTU, routes (table 2022/rules), firewall base; adapter/Mihomo cannot create or reconfigure TUN |
| Fixed-fd handoff | full | Helper passes fd to adapter; adapter sets `O_NONBLOCK`/`FD_CLOEXEC`; child `pre_exec` duplicates only TUN fd to fd 100 and marks all other inherited descriptors CLOEXEC; post-spawn verifies single `/dev/net/tun` fd and TUNGETIFF name |
| Mihomo route/redirect ownership | full | Forced `auto-route: false`, `auto-redirect: false`, `auto-detect-interface: false`, `gso: false`; profile auto-redirect/GSO rejected |
| Crash/restart/cleanup | full | Adapter detects exit, restarts with existing valid fd or recreates through helper, rate limited; daemon cleans stale helper TUN state on adapter recovery/shutdown; shutdown destroys interface/routes/rules |
| Private controller | full | Unix socket only in 0700 runtime dir, socket 0600, no TCP/TLS/pipe listener, no API secret dependency; adapter socket 0600 with daemon peer credential checks |
| Least privilege | full | Adapter child clears capabilities ambient/no_new_privs/non-dumpable; Mihomo child runs unprivileged with empty CapEff, matching uid/gid and no_new_privs; adapter verifies executable identity by device/inode |
| SELinux/systemd | partial | Dedicated `obsidian_t`, `obsidian_adapter_t`, `obsidian_mihomo_t` domains and systemd hardening; policy builds in CI; SELinux-enforcing runtime verification requires a host with enforcing policy and is not available in the container |
| Local SOCKS/HTTP inbounds | unsupported | Inbound listeners are disabled by design; traffic enters through helper-owned TUN |
| Connection statistics | partial | Snapshot from Mihomo `/connections` (active connections and byte totals); cumulative totals/DNS query counters unavailable |

## Verification status

- Adapter unit tests, supervisor tests, lifecycle/readiness/crash detection,
  controller privacy, validation/activation/LKG rollback, real proxy traffic,
  DNS/rules/groups and provider tests run in GitHub-hosted Fedora 45 CI via
  `obsidian-adapter` test binaries.
- Privileged TUN tests run in the GitHub-hosted Fedora 45 container when
  `/dev/net/tun` and `ip` are available; otherwise they report
  `TUN_TEST_BLOCKED` with the specific reason instead of passing silently.
- Fedora 44 compatibility uses the same Rust/Python-free runtime dependencies
  and package layout; primary CI target is Fedora 45 x86_64.
- Legal review for GPL-3.0 distribution of the bundled Mihomo binary remains
  an external gate before any public release.
