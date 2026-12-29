# Obsidian Linux Core

Fail-closed application firewall and native networking engine for Fedora Linux
(44/45), implemented as a first-party Rust workspace.

## Components and architecture

- `obsidiand` - authoritative Rust daemon: identity, authorization, policy,
  lifecycle, state, typed versioned Unix-socket IPC, nftables enforcement, eBPF
  attribution, and the narrow privileged helper for TUN setup and inbound
  authorization. Runs as the unprivileged `obsidian` service account with only
  `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_BPF`, and `CAP_PERFMON`.
- `obsidian-engine` - separate native Rust networking engine. It drops all
  capabilities at startup, has no shell-out path to external proxy binaries or
  legacy proxy runtimes, and asks Core for authorization before forwarding
  local inbound or TUN traffic.
- `obsidianctl` - CLI thin client that speaks typed IPC to the daemon.

The daemon is the only policy authority. The engine socket is mode `0600` and
checks the supervising daemon's `SO_PEERCRED` uid and PID. The daemon IPC socket
is mode `0660`; privileged mutations require root or Polkit
(`org.obsidian.firewall.modify`) after a `/proc` uid cross-check and fail closed
otherwise. The existing React/Tauri UI lives outside this repository and was
not modified; see `docs/ui-api-contract.md` for the current API and
compatibility notes.

## Build and test

Build packages and test on Fedora 44/45 (or use the GitHub Actions container
jobs, which install the build dependencies):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --workspace --release --locked
cargo test --workspace --locked
cargo build -p obsidian-bpf --release --locked
make -f /usr/share/selinux/devel/Makefile -C packaging/selinux obsidian.pp
```

The `Build and Test` workflow (`.github/workflows/build.yml`) runs these checks
on Fedora 44 and Fedora 45, builds RPMs from a committed `git archive` source
tarball, inspects RPM contents, and runs an isolated install/upgrade/uninstall
lifecycle check before generating checksums and uploading validated artifacts.
Kernel-level BPF, TUN, DNS, and SELinux-enforcing runtime tests require a
disposable VM harness and are reported as `BLOCKED` by the
`linux-kernel-checks` job when `/dev/kvm` is unavailable.

## Fedora packaging

The spec is `packaging/rpm/obsidian.spec`. It expects `Source0` in the RPM
build `SOURCES` directory with the name `obsidian-0.1.0.tar.gz`:

```sh
TOP=$HOME/rpmbuild
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
git archive --format=tar.gz --prefix=obsidian-0.1.0/ \
  -o "$TOP/SOURCES/obsidian-0.1.0.tar.gz" HEAD
cp packaging/rpm/obsidian.spec "$TOP/SPECS/"
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/obsidian.spec"
```

`Release` defaults to `1%{?dist}` and can be overridden for upgrade tests with
`--define "obsidian_release 2"`. The package installs:

- `/usr/bin/obsidiand`, `/usr/bin/obsidian-engine`, `/usr/bin/obsidianctl`
- `/usr/lib/systemd/system/obsidian.service`
- `/usr/lib/tmpfiles.d/obsidian.conf`
- `/etc/obsidian/obsidian.toml` (`%config(noreplace)`)
- `/usr/lib/obsidian/bpf_lsm_tracker.bpf.o`
- `/usr/share/obsidian/selinux/obsidian.{te,fc}` and
  `/usr/share/selinux/packages/obsidian.pp`
- `/usr/share/polkit-1/actions/org.obsidian.firewall.policy`

Install/upgrade/uninstall lifecycle checks are executed in the CI container
with `rpm -ivh`, `rpm -Uvh` (release 2), and `rpm -e`, verifying ownership,
permissions, and removal of package files.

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

Optional keys override engine/BPF paths: `engine_bin`, `engine_socket`,
`engine_data`, `bpf_object`. CLI flags take precedence over the file.

## Native engine capabilities

- Protocols: Direct TCP/UDP; VMess AEAD; VLESS; Shadowsocks classic AEAD
  (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`,
  `xchacha20-ietf-poly1305`). VMess/VLESS/Shadowsocks implementations are
  present and compile, but interoperability against production servers is not
  runtime-verified in this release candidate.
- Profiles: strict Clash-compatible YAML import/validation, export, multiple
  profiles with atomic persistence, transactional updates and activation
  rollback, subscription import/update with SSRF protections and URL redaction.
- Proxy/rule providers, proxy groups (`select`, `url-test`, `fallback`,
  `load-balance`), ordered routing (`DOMAIN`, `DOMAIN-SUFFIX` with label
  boundary, `DOMAIN-KEYWORD`, `DOMAIN-REGEX`, `IP-CIDR`, `IP-CIDR6`,
  `SRC-PORT`, `DST-PORT`, `PROCESS-NAME`, `RULE-SET`, `MATCH`), DNS
  forwarding/cache/fake-IP, and userspace TUN forwarding code.
- Unsupported behavior is rejected explicitly at validation: WebSocket/gRPC/
  HTTP2/REALITY/Vision transports, legacy VMess MD5 auth, unknown ciphers,
  SIP003 plugins, transparent proxy/`redir-port`/`tproxy-port`,
  `external-controller`/`secret`, `allow-lan`, privileged listener ports
  (<1024), conflicting listener ports, `GEOIP`/`GEOSITE`, DNS
  `fallback-filter`/DoH/`nameserver-policy`, TUN `stack: system`,
  `auto-redirect`/GSO, and unknown directives.

See `docs/compatibility.md` for the full matrix and verification status.

## Security and privilege boundaries

SELinux must remain enforcing. Unknown traffic is denied by default. The
engine runs unprivileged: the daemon creates the TUN device and configures
routes through a helper socket authenticated with `SO_PEERCRED`, and the engine
clears capabilities, ambient capabilities, `no_new_privs`, and non-dumpable
state at startup. Local SOCKS5/HTTP inbounds ask Core for a per-connection
authorization decision via the helper and fail closed. TUN traffic is subject
to nftables output enforcement and Core `AuthorizeTun` checks. IPC frames are
length-bounded to `MAX_FRAME_SIZE` (1 MiB) and malformed/oversized frames are
rejected.

## Known limitations and unverified paths

- End-to-end VMess/VLESS/Shadowsocks/TLS interoperability against real proxy
  servers is not verified.
- TUN packet forwarding, routing table changes, eBPF load/attach/event
  delivery, and SELinux enforcing-mode installation require privileged runtime
  testing that is blocked by host safety restrictions in this environment.
- Fragmented IP packets are dropped; no IP reassembly/fragmentation or TCP
  window scaling in the userspace TUN stack.
- Firewalld state is observed in diagnostics only; Obsidian does not reconcile
  firewalld reloads automatically.
- `lazy` on URL-test groups is accepted as a hint but health checks still run
  on their interval.
- No legacy external proxy runtime, controller API, or third-party proxy
  runtime dependency is used; Clash YAML compatibility is limited to the
  explicitly supported subset above.

## CLI overview

```sh
obsidianctl status
obsidianctl health
obsidianctl diagnostics
obsidianctl firewall
obsidianctl enforcement
obsidianctl apps
obsidianctl app-identify <pid>
obsidianctl rules list
obsidianctl rules add --name <name> --action allow|deny
obsidianctl pending list
obsidianctl pending allow <id>
obsidianctl pending deny <id>
obsidianctl events --limit 50
obsidianctl config
obsidianctl logs --lines 50
obsidianctl recovery
obsidianctl network status|start|stop|restart
obsidianctl profile list|import|import-url|export|show|use|update|delete
obsidianctl proxy list|select|test|latency|group-list|group-show|group-select|group-test
obsidianctl routing
obsidianctl provider list|update
obsidianctl dns
obsidianctl tun
obsidianctl connection-diagnostics
obsidianctl engine-diagnostics
obsidianctl compatibility
```

## Firewalld

Obsidian observes firewalld state in diagnostics but does not automatically
reconcile firewalld reloads. Its own table (`inet obsidian`) is rebuilt from
stored rules on daemon start and on every rule mutation.

## Linux core documentation

- `docs/cli-command-matrix.md`
- `docs/ui-api-contract.md`
- `docs/compatibility.md`
