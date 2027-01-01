%{!?obsidian_release:%global obsidian_release 1}
# The bundled Mihomo binary is an upstream prebuilt without a Fedora build-id.
%global _missing_build_ids_terminate_build 0

Name:           obsidian
Version:        0.1.0
Release:        %{obsidian_release}%{?dist}
Summary:        Obsidian Linux fail-closed firewall daemon, Mihomo adapter and CLI
License:        Proprietary AND GPL-3.0-only
URL:            https://github.com/augmented-meringue/Linux
Source0:        %{name}-%{version}.tar.gz
Source1:        mihomo-linux-amd64-v1.19.36.gz

BuildRequires:  rust >= 1.85
BuildRequires:  cargo
BuildRequires:  clang
BuildRequires:  llvm-devel
BuildRequires:  libbpf-devel
BuildRequires:  elfutils-libelf-devel
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig
BuildRequires:  openssl-devel
BuildRequires:  bpftool
BuildRequires:  selinux-policy-devel
BuildRequires:  checkpolicy

Requires:       nftables
Requires:       iproute
Requires:       systemd
Requires:       polkit
Requires:       ca-certificates
Requires:       selinux-policy-targeted
Requires(pre):  shadow-utils
Requires(post): policycoreutils
Requires(postun): policycoreutils
Provides:       obsidian-mihomo-adapter

%description
Obsidian Linux Core is a fail-closed application firewall daemon with nftables
enforcement, eBPF attribution, an unprivileged adapter that supervises the
slimmed Mihomo v1.19.36 (built from the pinned source with
patches/0001-slim-mihomo.patch, system TUN stack, no gVisor, -trimpath and
-ldflags=-s -w with Version/BuildTime metadata) networking engine, and an
authenticated CLI.
The daemon runs as the unprivileged obsidian account with a narrow capability
set; the bundled SELinux policy confines daemon, adapter and Mihomo to separate
domains. Mihomo is GPL-3.0-only; see %{_datadir}/obsidian/mihomo/NOTICE.

%prep
%autosetup
gunzip -c %{SOURCE1} > %{_builddir}/%{name}-%{version}/mihomo
[ -n "%{?_mihomo_sha256}" ] || { echo "Error: _mihomo_sha256 must be set" >&2; exit 1; }
printf '%s  %s\n' "%{?_mihomo_sha256}" %{_builddir}/%{name}-%{version}/mihomo | sha256sum -c -
chmod 0755 %{_builddir}/%{name}-%{version}/mihomo

%build
# The BPF object is built by crates/obsidian-bpf/build.rs via clang/bpftool and
# then linked into the daemon. obsidian-ebpf-common is a shared no_std crate.
cargo build --release --workspace --locked
make -f /usr/share/selinux/devel/Makefile -C packaging/selinux obsidian.pp

%install
install -Dm755 target/release/obsidiand %{buildroot}/%{_bindir}/obsidiand
install -Dm755 target/release/obsidianctl %{buildroot}/%{_bindir}/obsidianctl
install -Dm755 target/release/obsidian-adapter %{buildroot}/%{_bindir}/obsidian-adapter
install -Dm755 mihomo %{buildroot}/%{_libexecdir}/obsidian/mihomo
install -Dm644 packaging/mihomo/NOTICE %{buildroot}/%{_datadir}/obsidian/mihomo/NOTICE
BPF_OBJ=$(find target/release/build -path '*/out/bpf_lsm_tracker.bpf.o' -type f | head -n1)
if [ -z "$BPF_OBJ" ]; then
  echo "BPF object was not produced by the build" >&2
  exit 1
fi
install -Dm644 "$BPF_OBJ" %{buildroot}/%{_prefix}/lib/obsidian/bpf_lsm_tracker.bpf.o
install -Dm644 packaging/systemd/obsidian.service %{buildroot}/%{_unitdir}/obsidian.service
install -Dm644 packaging/tmpfiles/obsidian.conf %{buildroot}/%{_tmpfilesdir}/obsidian.conf
install -Dm644 packaging/config/obsidian.toml.example %{buildroot}/%{_sysconfdir}/obsidian/obsidian.toml
install -Dm644 packaging/selinux/obsidian.te %{buildroot}/%{_datadir}/obsidian/selinux/obsidian.te
install -Dm644 packaging/selinux/obsidian.fc %{buildroot}/%{_datadir}/obsidian/selinux/obsidian.fc
install -Dm644 packaging/selinux/obsidian.pp %{buildroot}/%{_datadir}/selinux/packages/obsidian.pp
install -Dm644 packaging/polkit/org.obsidian.firewall.policy %{buildroot}/%{_datadir}/polkit-1/actions/org.obsidian.firewall.policy

%pre
getent group obsidian >/dev/null || groupadd -r obsidian
getent passwd obsidian >/dev/null || useradd -r -g obsidian -d /var/lib/obsidian -s /sbin/nologin obsidian

%post
systemd-tmpfiles --create %{_tmpfilesdir}/obsidian.conf || :
if [ -x /usr/sbin/semodule ]; then
  semodule -i /usr/share/selinux/packages/obsidian.pp || :
fi
if command -v restorecon >/dev/null 2>&1; then
  restorecon -R /usr/bin/obsidiand /usr/bin/obsidian-adapter /usr/libexec/obsidian /usr/lib/obsidian /etc/obsidian /run/obsidian /var/lib/obsidian >/dev/null 2>&1 || :
fi
%systemd_post obsidian.service

%preun
%systemd_preun obsidian.service

%postun
if [ "$1" -eq 0 ] && [ -x /usr/sbin/semodule ]; then
  semodule -r obsidian >/dev/null 2>&1 || :
fi
%systemd_postun_with_restart obsidian.service

%files
%license LICENSE
%{_bindir}/obsidiand
%{_bindir}/obsidianctl
%{_bindir}/obsidian-adapter
%dir %{_libexecdir}/obsidian
%{_libexecdir}/obsidian/mihomo
%{_unitdir}/obsidian.service
%{_tmpfilesdir}/obsidian.conf
%dir %{_prefix}/lib/obsidian
%{_prefix}/lib/obsidian/bpf_lsm_tracker.bpf.o
%dir %{_sysconfdir}/obsidian
%config(noreplace) %{_sysconfdir}/obsidian/obsidian.toml
%dir %{_datadir}/obsidian
%dir %{_datadir}/obsidian/mihomo
%{_datadir}/obsidian/mihomo/NOTICE
%dir %{_datadir}/obsidian/selinux
%{_datadir}/obsidian/selinux/obsidian.te
%{_datadir}/obsidian/selinux/obsidian.fc
%{_datadir}/selinux/packages/obsidian.pp
%{_datadir}/polkit-1/actions/org.obsidian.firewall.policy

%changelog
* Thu Jan 01 2027 Obsidian <obsidian@example.com> - 0.1.0-2
- Build slimmed Mihomo from source with patches/0001-slim-mihomo.patch
- Inject Mihomo Version/BuildTime metadata and align TUN with fake-ip
- Update TUN stack from gvisor to system
- Update build and CI workflow for source-built mihomo
- Make SHA-256 checksum dynamic in packaging and CI checks
- Update RPM spec and workflow to accept new mihomo binary
* Wed Dec 30 2026 Obsidian <obsidian@example.com> - 0.1.0-1
- Replace legacy engine with unprivileged Mihomo v1.19.36 adapter
- Keep TUN creation/routing/firewall ownership in Obsidian helper
