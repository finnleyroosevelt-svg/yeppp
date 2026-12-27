#!/usr/bin/env bash
# Download, verify and install the pinned Fedora 44 update kernel inside the
# disposable Fedora 44 guest. RPM signatures and SHA-256 values are verified.
set -Eeuo pipefail
LOCK="${1:?usage: guest-install-updated-kernel.sh <lock.json> <key.asc>}"
KEY="${2:?key file required}"

WORK=/var/tmp/obs-identity/update-kernel
rm -rf "$WORK"
mkdir -p "$WORK/rpms" "$WORK/rpmdb"

echo "=== Updated Fedora 44 kernel installation ==="
date -u
echo "Running kernel before update: $(uname -r)"
cat /etc/os-release

KEY_FPR="$(gpg --batch --with-colons --show-keys "$KEY" |
    awk -F: '$1 == "fpr" { print $10; exit }')"
LOCK_FPR="$(python3 - "$LOCK" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["signing_key_fingerprint"])
PY
)"
echo "Pinned key fingerprint: $LOCK_FPR"
echo "Key file fingerprint:   $KEY_FPR"
if [ "$KEY_FPR" != "$LOCK_FPR" ]; then
    echo "FATAL: pinned Fedora key fingerprint mismatch" >&2
    exit 1
fi
if [ -r /etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary ]; then
    gpg --batch --with-colons --show-keys /etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary |
        awk -F: '$1 == "fpr" { print "Guest rpm-gpg fingerprint: " $10 }'
fi

echo "--- Downloading pinned kernel RPMs ---"
python3 - "$LOCK" <<'PY' > "$WORK/package-list.tsv"
import json, sys
for p in json.load(open(sys.argv[1]))["packages"]:
    print(f"{p['name']}\t{p['nevra']}\t{p['filename']}\t{p['url']}\t{p['sha256']}")
PY
cat "$WORK/package-list.tsv"
while IFS=$'\t' read -r name nevra filename url sha; do
    echo "Downloading $nevra"
    curl -fL --retry 3 --retry-delay 3 --connect-timeout 30 \
        -o "$WORK/rpms/$filename" "$url"
done < "$WORK/package-list.tsv"

echo "--- Verifying downloaded RPM SHA-256 values ---"
while IFS=$'\t' read -r name nevra filename url sha; do
    actual="$(sha256sum "$WORK/rpms/$filename" | awk '{print $1}')"
    echo "$filename actual=$actual expected=$sha"
    if [ "$actual" != "$sha" ]; then
        echo "FATAL: SHA-256 mismatch for $filename" >&2
        exit 1
    fi
done < "$WORK/package-list.tsv"

echo "--- Verifying RPM OpenPGP signatures against pinned Fedora key ---"
echo "STEP=rpm_import_system_db"
# Use the guest's standard rpmdb. A temporary rpmdb under /var/tmp is not
# accessible under Fedora SELinux rpmdb_t policy while Enforcing (AVC observed).
# rpm --import expects the ASCII-armored pinned Fedora public key.
timeout 60 rpm --import "$KEY"
echo "STEP=rpmchecksig"
set +e
timeout 180 rpmkeys --checksig "$WORK/rpms"/*.rpm \
    > "$WORK/rpm-checksig.txt" 2>&1
checksig_rc=$?
set -e
echo "STEP=rpmchecksig_done rc=$checksig_rc"
cat "$WORK/rpm-checksig.txt"
if [ "$checksig_rc" -ne 0 ] ||
    ! grep -q 'digests signatures OK' "$WORK/rpm-checksig.txt"; then
    echo "FATAL: RPM signature verification did not report OK" >&2
    exit 1
fi
echo "--- RPM signature details ---"
for rpmfile in "$WORK/rpms"/*.rpm; do
    rpm -qp --qf '%{NAME}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}|SIGPGP=%{SIGPGP:pgpsig}|RSAHEADER=%{RSAHEADER:pgpsig}|DSAHEADER=%{DSAHEADER:pgpsig}\n' \
        "$rpmfile"
done | tee "$WORK/rpm-signatures.txt"

KREL="$(rpm -qp --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' \
    "$WORK/rpms"/kernel-core-*.rpm)"
LOCK_KREL="$(python3 - "$LOCK" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["kernel_release"])
PY
)"
echo "--- existing base BLS entries ---"
ls -l /boot/loader/entries || true
cat /boot/loader/entries/*6.19*.conf 2>/dev/null || true
echo "--- existing files ---"
ls -l /boot/vmlinuz-* /boot/initramfs-* 2>/dev/null || true
echo "Kernel release from RPM: $KREL"
echo "Pinned kernel release:   $LOCK_KREL"
if [ "$KREL" != "$LOCK_KREL" ]; then
    echo "FATAL: kernel release mismatch" >&2
    exit 1
fi

echo "--- Installing pinned kernel packages ---"
dnf install -y --setopt=install_weak_deps=False "$WORK/rpms"/*.rpm \
    > "$WORK/dnf-install.log" 2>&1 || {
        echo "FATAL: dnf install of pinned kernel failed" >&2
        tail -100 "$WORK/dnf-install.log" >&2
        exit 1
    }
tail -30 "$WORK/dnf-install.log"
test -f "/boot/vmlinuz-$KREL" || {
    echo "FATAL: /boot/vmlinuz-$KREL was not created" >&2
    exit 1
}
if [ ! -s "/boot/initramfs-$KREL.img" ]; then
    echo "Initramfs missing after RPM post-install; building uncompressed initramfs with dracut"
    dracut --force --no-compress --kver "$KREL" "/boot/initramfs-$KREL.img" \
        > "$WORK/dracut.log" 2>&1 || {
        echo "FATAL: dracut fallback failed" >&2
        tail -100 "$WORK/dracut.log" >&2
        exit 1
    }
    tail -20 "$WORK/dracut.log"
fi
test -s "/boot/initramfs-$KREL.img" || {
    echo "FATAL: /boot/initramfs-$KREL.img was not created" >&2
    exit 1
}
echo "--- Setting default boot entry ---"
entry_file="$(ls /boot/loader/entries/*"$KREL"*.conf 2>/dev/null | head -1)"
entry_id="$(basename "$entry_file" .conf 2>/dev/null || true)"
echo "BLS entry file: $entry_file"
echo "BLS entry id: $entry_id"
cat "$entry_file" 2>/dev/null || true
if command -v grubby >/dev/null 2>&1; then
    grubby --set-default "/boot/vmlinuz-$KREL" || true
fi
# Fedora's grubenv can be a sparse Btrfs file that GRUB cannot update, so
# recreate it as a normal file and point saved_entry at the new BLS entry.
if command -v grub2-editenv >/dev/null 2>&1 && [ -n "$entry_id" ]; then
    rm -f /boot/grub2/grubenv
    grub2-editenv /boot/grub2/grubenv create
    grub2-editenv /boot/grub2/grubenv set "saved_entry=$entry_id"
    if command -v grub2-set-default >/dev/null 2>&1; then
        grub2-set-default "$entry_id" || true
    fi
fi
# Also bake the default into grub.cfg in case GRUB cannot read grubenv.
if [ -f /etc/default/grub ] && [ -n "$entry_id" ]; then
    sed -i '/^GRUB_DEFAULT=/d' /etc/default/grub
    printf 'GRUB_DEFAULT="%s"\n' "$entry_id" >> /etc/default/grub
    if command -v grub2-mkconfig >/dev/null 2>&1; then
        grub2-mkconfig -o /boot/grub2/grub.cfg > "$WORK/grub-mkconfig.log" 2>&1 || {
            echo "WARNING: grub2-mkconfig failed" >&2
            tail -40 "$WORK/grub-mkconfig.log" >&2
        }
    fi
fi
echo "--- grubenv after update ---"
grub2-editenv /boot/grub2/grubenv list 2>/dev/null || true
echo "--- grub.cfg default lines ---"
grep -nE 'set default|saved_entry|load_env|blscfg|GRUB_DEFAULT' /boot/grub2/grub.cfg | head -40 || true
echo "--- /etc/default/grub ---"
grep '^GRUB_DEFAULT=' /etc/default/grub || true
if command -v grubby >/dev/null 2>&1; then
    grubby --info=DEFAULT
fi
echo "Installed kernel RPMs:"
rpm -q kernel kernel-core kernel-modules kernel-modules-core
echo "UPDATED_KERNEL_INSTALLED=$KREL"
