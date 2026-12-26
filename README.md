# Obsidian Linux Core

Fail-closed application firewall for Fedora Linux (44/45).

## Components

- `obsidiand` - Rust daemon (systemd service): policy, nftables, eBPF attribution, Mihomo supervision, IPC.
- `obsidianctl` - CLI communicating over authenticated Unix socket.

## Build

```
cargo build --release
```

## Test

```
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

## Packaging

RPM spec: `packaging/rpm/obsidian.spec`.

## Security

SELinux must remain enforcing. Firewalld remains supported. Unknown traffic is denied by default.
