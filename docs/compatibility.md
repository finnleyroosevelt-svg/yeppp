# Obsidian Native Networking Engine: Compatibility Matrix

This matrix describes the behavior implemented in source. The Rust
workspace compiles and its formatting, Clippy, workspace tests, release build,
BPF object build, SELinux policy build, RPM build, RPM content checks, and
install/upgrade/uninstall lifecycle checks run on Fedora 44 and Fedora 45 in
GitHub Actions. Unit and integration tests cover profile validation, routing
rules, DNS caching/fake-IP/local UDP+TCP DNS, direct TCP/UDP roundtrips
(including IPv6 loopback), IPC authorization and framing, engine profile
lifecycle/rollback, and packaging layout. Entries marked "partial" have real
implementation code but also explicit limitations; entries marked "unsupported"
are rejected during profile parsing/validation with an explicit error, never
silently ignored. End-to-end proxy protocol interoperability against real
VMess/VLESS/Shadowsocks servers and privileged TUN/BPF/enforcing-SELinux paths
remain runtime-unverified; see "Verification status" below.

Run `obsidianctl compatibility` after building to get the same matrix from the
engine itself.

## Protocols

| Feature | Status | Notes |
|---|---|---|
| Direct (TCP, UDP) | full | Direct outbound for TCP and UDP |
| VMess AEAD (TCP, UDP) | partial | Standard AEAD request header and ChunkStream body framing (AES-128-GCM, ChaCha20-Poly1305). Legacy MD5 auth, alterId != 0, mux, ChunkMasking and GlobalPadding rejected/unsupported. Not runtime-verified. |
| VLESS (TCP, UDP) | partial | Version 0 header, UUID, TCP/UDP commands, response header validation. Plaintext only (no VLESS encryption); non-empty `flow` rejected. Not runtime-verified. |
| Shadowsocks classic AEAD (TCP, UDP) | partial | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305` with EVP_BytesToKey + HKDF-SHA1 framing. SIP003 plugins and Shadowsocks 2022 rejected. Not runtime-verified. |
| HTTP/SOCKS5 outbound proxy | unsupported | Rejected at import (`unsupported proxy type`). |

## Transports

| Feature | Status | Notes |
|---|---|---|
| TCP | full | Best-effort SO_MARK 0x2022; loop prevention is primarily the daemon's uidrange routing rule |
| TLS | partial | rustls with webpki roots, SNI (`server_name`/`servername`), explicit `skip-cert-verify`. Not runtime-verified. |
| WebSocket (`ws-opts`, `network: ws`) | unsupported | Explicitly rejected |
| gRPC (`grpc-opts`, `network: grpc`) | unsupported | Explicitly rejected |
| HTTP/2 (`network: h2`) | unsupported | Explicitly rejected |
| REALITY (`reality-opts`) | unsupported | Explicitly rejected |
| Vision (`flow: xtls-rprx-vision`) | unsupported | Explicitly rejected |

## Profiles and subscriptions

| Feature | Status | Notes |
|---|---|---|
| Strict YAML import/validation | full | Unknown/unsupported directives rejected with explicit errors; original YAML preserved |
| Export | full | Returns the original source YAML |
| Multiple profiles, atomic persistence | full | Per-profile JSON with atomic temp-file + fsync + rename |
| Profile activation rollback | partial | Failed apply restores the previous active profile (offline/integration-tested for listener bind failure); full runtime rollback with privileged TUN/DNS services pending |
| Subscription import/update | partial | HTTP(S) Clash YAML only; public-IP-only targets, DNS-pinned resolution, manual validated redirects, size cap; transactional update. Base64/URI subscription formats unsupported. |
| Proxy providers | partial | HTTP/file YAML, strict unknown-key rejection, regex `filter`, transactional cache update, periodic refresh and health-check probing. |
| Rule providers | partial | HTTP/file, `classical`/`domain`/`ipcidr` behavior, YAML `payload:` and text lines, strict unknown-key rejection, atomic cache update, periodic refresh, and live `RULE-SET` lookup in routing. Geo databases not supported. |
| Privileged proxy/DNS listener ports (<1024) | unsupported | Rejected at validation: the engine is unprivileged; use ports >= 1024, or TUN `dns-hijack: any:53` for port 53 |
| Conflicting listener ports | unsupported | Duplicate ports across `mixed-port`/`port`/`socks-port` are rejected explicitly instead of silently ignored at bind time |
| `allow-lan: true` | unsupported | Rejected explicitly: local proxy inbound authorization needs a local process identity, so non-loopback LAN inbounds are not exposed; use TUN forwarding instead |
| Subscription "rules" | partial | Rules inside subscribed YAML are applied; there is no separate subscription-rule transformation engine |

## Proxy groups

| Feature | Status | Notes |
|---|---|---|
| `select` | full | Manual selection via `ProxyGroupSelect`/`ProxySelect` |
| `url-test` | partial | Real HTTPS/HTTP request through the proxy tunnel with status validation; anti-flap tolerance; per-group `interval` honored by scheduler (minimum 5 s); failed checks clear latency/health; `lazy` accepted as a no-op performance hint (checks still run periodically). Not runtime-verified. |
| `fallback` | full | First healthy proxy in declared order; failed proxies are marked unhealthy |
| `load-balance` | partial | Per-connection round-robin across healthy proxies; other strategies rejected |
| Group `use` (providers) | full | Provider proxies added to group candidates |
| Group `disable-udp` | full | UDP routed to such a group is rejected |
| Group `lazy` | partial | Accepted as a Clash performance hint; not used to skip checks (routing behavior unaffected) |
| Nested groups / cycle detection | full | Cycles rejected at validation |
| Health-check URL probing from provider `health-check` | partial | Scheduler probes provider proxies through the real tunneled HTTP(S) request; interval honored (minimum 5 s); not runtime-verified |

## Routing

| Feature | Status | Notes |
|---|---|---|
| `DOMAIN`, `DOMAIN-SUFFIX` (label boundary), `DOMAIN-KEYWORD`, `DOMAIN-REGEX` | full | Ordered first-match routing |
| `IP-CIDR`, `IP-CIDR6` | full | Real IPv4/IPv6 prefix matching; `no-resolve` honored |
| `SRC-PORT`, `DST-PORT` | full | Single ports and ranges |
| `RULE-SET` | partial | Rule-provider lookup (domain/classical/ipcidr); missing provider rejected at apply; IP CIDR providers use multi-address DNS results and avoid DNS for domain-only providers; no geo DB |
| `MATCH` | full | Terminal fallback |
| `PROCESS-NAME` | partial | Matches only when the local process can be resolved from `/proc` |
| `GEOIP`, `GEOSITE` | unsupported | Rejected with explicit error (no bundled databases) |
| Mode `rule` / `global` / `direct` | full | `global` uses `GLOBAL` group or first group |
| Rule `no-resolve` | full | Skips IP resolution for IP rules |
| Other rule options | unsupported | Rejected |

## DNS

| Feature | Status | Notes |
|---|---|---|
| Explicit upstream nameservers (UDP/TCP with TCP fallback) | full | Never uses the system resolver when DNS is configured; upstream sockets use loop-prevention routing; strict response ID/QR/opcode/question validation |
| TTL cache | full | Bounded TTL clamp; separate real-IP cache with size cap; CNAME chain owner filtering |
| IPv4 / IPv6 | full | A and optional AAAA (`ipv6: true`); fake-IP mode returns NODATA for AAAA |
| Local DNS server (UDP + TCP) | full | `listen` required when `enable: true`; bound before activation with bounded concurrency and shutdown |
| Fake-IP | partial | Pool allocation with wraparound/LRU eviction, reverse mapping in TUN and proxy routing; fake-ip-filter bypass with Clash wildcard semantics; DNS listener answers A with fake IP TTL 1. Not runtime-verified. |
| DNS over proxy / nameserver-policy | unsupported | `nameserver-policy`, DoH, `fallback-filter`, geosite/rule-set fake-ip-filter entries rejected; `fake-ip-filter` supports domain/wildcard entries only |
| Routing-aware DNS forwarding | partial | Domain resolution for IP rules (unless `no-resolve`) and outbound connections uses the configured resolver; DNS queries themselves go to configured nameservers only, not through a proxy |
| `default-nameserver` | partial | Validated; appended as extra fallback nameservers because nameserver hostnames are rejected |
| Top-level `ipv6` | partial | Enables IPv6 listeners and DNS AAAA resolution when a DNS block exists; TUN handles both families regardless |
| DNS leak prevention | partial | Configured resolver only; direct connections resolve through the configured resolver; no system resolver when DNS is configured; forwarded upstream responses must match the request and bail on mismatch |

## TUN and traffic forwarding

| Feature | Status | Notes |
|---|---|---|
| Privilege separation | full | Engine drops capabilities; daemon creates TUN via `/dev/net/tun`, configures routing table 2022 and passes the fd with SCM_RIGHTS. Helper verifies SO_PEERCRED pid/uid plus socket-table ownership. |
| IPv4 / IPv6 packet parsing | partial | TCP/UDP with checksum validation; IPv6 extension headers skipped; fragmented packets dropped (no IP reassembly/fragmentation) |
| UDP forwarding and DNS hijack | partial | Per-flow UDP tunnels with idle reset, Core AuthorizeTun check and MTU enforcement; DNS port 53 hijack to local resolver; not runtime-verified |
| TCP forwarding | partial | Userspace state machine: handshake, MSS option, unacked queue with exponential-backoff retransmission (max 8), ACK/window updates, bounded out-of-order reassembly, backpressure with window updates, FIN half-close, 5 s closed-state ACK retention; no window scaling; not runtime-verified |
| Auto-route | full | When `auto-route: true`, daemon installs table 2022 routes/rules with euid/fwmark bypass; when false, only the interface is configured |
| Auto-redirect / GSO | unsupported | Rejected explicitly |
| TUN `stack` | partial | `mixed`/`gvisor` accepted (userspace stack); `system` rejected explicitly |
| TUN `dns-hijack` | partial | `any:53` or IP literals honored; hijacked queries answered by the engine resolver |
| Loop prevention | partial | Unprivileged engine cannot set SO_MARK (needs CAP_NET_ADMIN/CAP_NET_RAW), so daemon installs uidrange bypass rules for the service euid plus fwmark 0x2022 defense in depth; nft base chain trusts only the service euid (daemon/engine run as `obsidian`; no user workloads run as that account) |
| MTU handling | partial | Interface MTU configured; TCP segments capped; UDP packets above MTU dropped |

## Core integration and security

| Feature | Status | Notes |
|---|---|---|
| Engine IPC authentication | full | Engine socket mode 0600, SO_PEERCRED uid + managed-child pid check on both sides, SO_PEERCRED socket checks per daemon RPC, frame size cap, timeouts |
| Admin authorization | full | Mutating engine/profile/proxy/provider operations require root or Polkit via `pkcheck`; fail closed |
| Local inbound authorization | partial | Each SOCKS5/HTTP connection asks Core via helper; helper verifies the claimed uid against `/proc/net/tcp{,6}`/`udp{,6}` socket ownership, process uid/exe/ppid and fd-to-socket inode ownership; SOCKS5 UDP pinned to control peer. Fail closed if helper unavailable. Rules requiring executable/service/container identity need readable `/proc` process and an owning uid. |
| TUN-path policy | partial | TUN traffic is subject to nft output enforcement before TUN (base chain: lo, service euid, rules, final drop); engine outbound sockets use fwmark 0x2022 and the service euid bypass rule. Engine also asks Core `AuthorizeTun` for every TUN-forwarded destination; no per-app identity is reconstructed inside TUN. |
| Rule `scope` enforcement | partial | `System` and `User(uid)` enforced in nft and Core matching; `Service`/`Container`/identity rules are rejected unless a uid is supplied (nftables cannot express service identity); identity remains refined in Core/BPF |
| Helper socket | full | Mode 0600, SO_PEERCRED exact engine pid/uid, direct-child/uid/exe verification, max frame size, fail closed |
| Engine supervision | partial | Daemon verifies engine peer credentials, executable identity, clears capabilities pre-exec and at startup, and restarts crashed engine with rate limiting; runtime verification pending |
| Rule persistence and nftables transactions | full | Rule mutations replace the whole nft chain in one atomic `nft -f` transaction before memory/storage commit with rollback; storage errors are returned; corrupt stored state fails startup closed |
| Firewalld integration | partial | Firewalld state is only observed (`firewall-cmd --state` in diagnostics); Obsidian does not automatically reconcile firewalld reloads |
| SQLite, eBPF, Polkit | reviewed | SQLite integrity check and corrupt-row errors fail closed; admin uid cross-checked against procfs before Polkit; eBPF attach failure falls back to nftables-only fail-closed mode (identity refinement unavailable) |

## Verification status

- **Compiled:** Rust Core/daemon/engine/CLI, BPF C/object, SELinux policy, and
  Fedora RPMs build in the Fedora 44/45 CI jobs.
- **Unit and integration tested (Fedora 44/45 CI):** profile parsing and
  unsupported-directive rejection, routing precedence/rule sets/CIDR/no-resolve,
  DNS resolver cache/fake-IP/mock-upstream and local UDP+TCP DNS server,
  direct TCP/UDP forwarding (IPv4 and IPv6 loopback), proxy connector refusal
  paths, engine profile apply/rollback/delete cleanup, IPC peer authorization
  and malformed/oversized framing, config validation, packaging layout, and RPM
  install/upgrade/uninstall lifecycle in a container.
- **Runtime verified:** only unprivileged loopback networking and mock DNS
  above. No production proxy server, nftables host enforcement, TUN interface,
  eBPF attach, or SELinux-enforcing runtime path is claimed as verified.
- **Blocked by host/runner safety:** kernel-level BPF load/attach/event delivery,
  TUN IPv4/IPv6 forwarding, DNS leak/caching through a real TUN, and
  SELinux-enforcing package/runtime tests require a disposable VM or host
  privileges. The `linux-kernel-checks` job records them as `BLOCKED` when no
  `/dev/kvm` VM harness is available and makes no host changes.
