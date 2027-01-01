# Obsidian Linux Core

Fail-closed application firewall and Mihomo-based networking product for Fedora
Linux (45 primary, 44 where supported), implemented as a Rust workspace.

## Components and architecture

- `obsidiand` - authoritative Rust daemon: identity, authorization, profile
  ownership, policy, lifecycle, typed Unix-socket IPC, nftables enforcement,
  eBPF attribution, and the narrow privileged helper for TUN setup, system
  routes and cleanup. Runs as the unprivileged `obsidian` service account with
  only `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`, and `CAP_PERFMON`.
- `obsidian-adapter` - small unprivileged Rust sidecar that supervises the
  package-managed Mihomo v1.19.36 binary, translates authorized typed
  operations into private Unix-controller calls, stores canonical profile YAML
  and performs transactional activation/rollback. It does not implement proxy
  protocols, DNS resolution, routing or packet processing.
- `mihomo` - pruned slim build of upstream Mihomo v1.19.36 at
  `/usr/libexec/obsidian/mihomo` (GPL-3.0-only; see `packaging/mihomo/NOTICE`
  and `patches/0001-slim-mihomo.patch`). Started externally by the adapter with
  empty `CapEff` and `no_new_privs`. It is the only networking engine; proxy
  protocols, DNS, proxy groups, routing rules and TUN packet processing are
  executed by Mihomo.
- `obsidianctl` - CLI thin client that speaks typed IPC to the daemon.

The legacy first-party networking engine runtime is removed. There is no fallback engine.

The daemon is the only policy authority. The adapter socket is mode `0600` and
checks the supervising daemon's `SO_PEERCRED` uid and PID. The daemon IPC socket
is mode `0660`; privileged mutations require root or Polkit
(`org.obsidian.firewall.modify`) after a `/proc` uid cross-check and fail closed
otherwise. See `docs/ui-api-contract.md` for the current API.

## TUN and controller security

- Obsidian helper creates the TUN device, assigns addresses/MTU, installs
  routing policy/firewall rules and removes them on stop, crash recovery and
  shutdown.
- Mihomo receives only the required TUN descriptor through a deliberate
  child-specific inheritance path: helper passes it to the adapter, the adapter
  sets `O_NONBLOCK`/`FD_CLOEXEC`, the child `pre_exec` duplicates it to fixed
  descriptor 100, clears CLOEXEC only there and marks every other inherited fd
  close-on-exec. The adapter verifies child executable identity, uid/gid,
  empty capability sets, `no_new_privs`, and the single `/dev/net/tun`
  descriptor after spawn.
- Mihomo is forced to `auto-route: false`, `auto-redirect: false`,
  `auto-detect-interface: false`, `gso: false`, `stack: system`,
  `dns-mode: disabled`. Automatic route/redirect takeover is rejected in
  profiles. Fake-IP is the standard DNS mode; `redir-host`, `prefer-h3` and
  DoQ are rejected or removed in the slim build.
- Controller is Unix-socket only: `external-controller` empty, no TCP/TLS/pipe
  controller, no secret dependency, private runtime directory `0700`, socket
  `0600`, no external UI/DoH servers or inbound listeners.
- DNS defaults from Mihomo are never allowed to leak public resolvers into
  runtime configuration; DNS is internal (`127.0.0.1:0`) and Mihomo performs
  resolution for TUN-hijacked queries.

## Build and test

Build packages and test on Fedora 45 (or use the GitHub Actions container job,
which downloads and verifies the pinned Mihomo asset and installs build
dependencies):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --workspace --release --locked
cargo test --workspace --locked
cargo build -p obsidian-bpf --release --locked
make -f /usr/share/selinux/devel/Makefile -C packaging/selinux obsidian.pp
```

The `Build and Test` workflow (`.github/workflows/build.yml`) runs formatting,
Clippy, release build, adapter unit/lifecycle/integration tests, a real-traffic
Mihomo TUN test in the privileged Fedora 45 container, BPF/SELinux builds, RPM
build from source tar + pinned Mihomo asset, RPM content inspection, and
install/upgrade/uninstall lifecycle checks. Required results are enforced from
real exit statuses. Legal review of GPL-3.0 distribution obligations for the
bundled Mihomo binary remains an external release gate.

## Fedora packaging

The spec is `packaging/rpm/obsidian.spec`. It expects `Source0`
(`obsidian-0.1.0.tar.gz`) and `Source1` (`mihomo-linux-amd64-v1.19.36.gz`) in
the RPM build `SOURCES` directory. The spec verifies the pinned Mihomo binary
SHA-256 and installs:

- `/usr/bin/obsidiand`, `/usr/bin/obsidian-adapter`, `/usr/bin/obsidianctl`
- `/usr/libexec/obsidian/mihomo` and `/usr/share/obsidian/mihomo/NOTICE`
- `/usr/lib/systemd/system/obsidian.service`
- `/usr/lib/tmpfiles.d/obsidian.conf`
- `/etc/obsidian/obsidian.toml` (`%config(noreplace)`)
- `/usr/lib/obsidian/bpf_lsm_tracker.bpf.o`
- `/usr/share/obsidian/selinux/obsidian.{te,fc}` and
  `/usr/share/selinux/packages/obsidian.pp`
- `/usr/share/polkit-1/actions/org.obsidian.firewall.policy`

Install/upgrade/uninstall lifecycle checks run in CI with `rpm -ivh`,
`rpm -Uvh` (release 2), and `rpm -e`, using `--nosignature` for unsigned test
RPMs and never disabling digest verification.

## Daemon configuration

`/etc/obsidian/obsidian.toml` is parsed strictly (unknown keys fail startup):

```toml
socket = "/run/obsidian/obsidian.sock"
data = "/var/lib/obsidian/obsidian.db"
log_level = "info"

[firewall]
default_deny = true   # false is rejected (fail-closed only)
ipv6 = true           # false is rejected

[identity]
resolve_sha256 = false
```

Optional keys override adapter/Mihomo/BPF paths: `adapter_bin`,
`adapter_socket`, `adapter_data`, `mihomo_bin`, `bpf_object`. CLI flags take
precedence over the file. Defaults are `/usr/bin/obsidian-adapter`,
`/run/obsidian/adapter.sock`, `/var/lib/obsidian/adapter`,
`/usr/libexec/obsidian/mihomo`, and `/usr/lib/obsidian/bpf_lsm_tracker.bpf.o`.

## Networking capabilities

Slim Mihomo v1.19.36 executes Shadowsocks, VLESS and VMess (TCP/UDP,
IPv4/IPv6, domain targets, TCP/WS/TLS/uTLS/REALITY transports), proxy groups
(`select`, `url-test`, `fallback`) with group-specific selection, latency
tests, fake-IP DNS with hosts and DoH/DoT upstreams, routing rules (DOMAIN,
DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR/IP-CIDR6, port/protocol rules,
RULE-SET, DIRECT/PROXY/REJECT/MATCH) and TUN packet processing on the system
stack. gRPC, Trojan, Snell, TUIC, Hysteria, WireGuard, SSH, Mieru, AnyTLS,
SOCKS5/HTTP outbounds, XHTTP/SplitHTTP, ECH, mux/SIP003, gVisor/Redir/TPROXY,
`redir-host`, DoQ, `prefer-h3`, load-balance/relay, embedded GEOIP/GEOSITE,
sniffer and the dashboard/metrics/pprof endpoints are removed. Runtime config
generation rejects directives that conflict with Obsidian ownership (inbound
listeners, `allow-lan`, controller or UI settings, transparent proxy,
iptables ownership, TUN auto-redirect/GSO, non-system stacks,
`geo-auto-update`) and validates missing provider assets.

`RoutingTest` performs a real TCP probe through an active TUN and reports the
matched rule/chains observed in Mihomo `/connections`; it returns
`NO_TRAFFIC` rather than fabricating a result when a flow cannot be observed.
DNS cache enumeration is removed because pinned Mihomo exposes only cache flush,
not reliable enumeration. See `docs/compatibility.md` for the full matrix and
verification status.
