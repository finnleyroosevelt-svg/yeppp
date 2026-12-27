#!/usr/bin/env bash
# Download and verify one pinned Fedora cloud image.
# Verifies:
#   1. The pinned key file fingerprint matches the lock file.
#   2. The pinned key fingerprint is present in Fedora's official keyring.
#   3. The signed CHECKSUM file has a GOOD signature from that exact key.
#   4. The pinned SHA-256 equals the value in the signed CHECKSUM file.
#   5. The downloaded image SHA-256 equals the pinned value.
# Any failure stops the job. There is no fallback image.
set -Eeuo pipefail

LOCK="${1:?lock file required}"
WORK="${2:?work directory required}"
OUT="${3:?output directory required}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "$ROOT/tests/vm/scripts/assertions.sh"

mkdir -p "$WORK" "$OUT"
LOG="$OUT/image-verification.txt"
exec > >(tee "$LOG") 2>&1

eval "$(python3 - "$LOCK" <<'PY'
import json, shlex, sys
d = json.load(open(sys.argv[1]))
keys = [
    "fedora_release", "architecture", "image_version", "image_name",
    "image_url", "image_size_bytes", "sha256", "checksum_file_name",
    "checksum_url", "signing_key_uid", "signing_key_fingerprint",
    "key_file", "fingerprint_trusted_source", "official_keyring_url",
]
for k in keys:
    print(f"{k.upper()}={shlex.quote(str(d[k]))}")
PY
)"

echo "=== Fedora cloud image verification ==="
echo "Fedora release: $FEDORA_RELEASE"
echo "Architecture: $ARCHITECTURE"
echo "Image version: $IMAGE_VERSION"
echo "Image name: $IMAGE_NAME"
echo "Image URL: $IMAGE_URL"
echo "Checksum URL: $CHECKSUM_URL"
echo "Pinned SHA-256: $SHA256"
echo "Pinned signing key: $SIGNING_KEY_UID"
echo "Pinned signing key fingerprint: $SIGNING_KEY_FINGERPRINT"
echo "Pinned fingerprint trusted source: $FINGERPRINT_TRUSTED_SOURCE"

IMG_DIR="$WORK/image"
mkdir -p "$IMG_DIR"

echo "--- Downloading image from official Fedora source ---"
curl -fL --retry 3 --retry-delay 3 --connect-timeout 30 \
    -o "$IMG_DIR/$IMAGE_NAME" "$IMAGE_URL"
echo "--- Downloading Fedora signed CHECKSUM ---"
curl -fL --retry 3 --retry-delay 3 --connect-timeout 30 \
    -o "$IMG_DIR/$CHECKSUM_FILE_NAME" "$CHECKSUM_URL"

actual_size="$(stat -c %s "$IMG_DIR/$IMAGE_NAME")"
assert_eq "$actual_size" "$IMAGE_SIZE_BYTES" "Downloaded image size in bytes"

KEY_PATH="$KEY_FILE"
case "$KEY_PATH" in
    /*) ;;
    *) KEY_PATH="$ROOT/$KEY_PATH" ;;
esac
[ -f "$KEY_PATH" ] || { echo "FATAL: pinned key file missing: $KEY_PATH"; exit 1; }

GNUPGHOME="$WORK/gnupg"
rm -rf "$GNUPGHOME"
mkdir -m 700 "$GNUPGHOME"
export GNUPGHOME

echo "--- Verifying pinned key file fingerprint ---"
key_fpr="$(gpg --batch --with-colons --show-keys "$KEY_PATH" |
    awk -F: '$1 == "fpr" { print $10; exit }')"
assert_eq "$key_fpr" "$SIGNING_KEY_FINGERPRINT" "Pinned public key fingerprint"

echo "--- Verifying fingerprint against Fedora official keyring ---"
curl -fsSL --retry 3 --retry-delay 3 -o "$WORK/fedora-current.gpg" "$OFFICIAL_KEYRING_URL"
official_fprs="$(gpg --batch --with-colons --show-keys "$WORK/fedora-current.gpg" |
    awk -F: '$1 == "fpr" { print $10 }')"
if ! grep -qx "$SIGNING_KEY_FINGERPRINT" <<<"$official_fprs"; then
    echo "FATAL: pinned fingerprint $SIGNING_KEY_FINGERPRINT not found in $OFFICIAL_KEYRING_URL"
    echo "Fingerprints in official keyring:"
    echo "$official_fprs"
    exit 1
fi
echo "ASSERT PASS: fingerprint $SIGNING_KEY_FINGERPRINT found in $OFFICIAL_KEYRING_URL"
echo "ASSERT PASS: fingerprint is anchored to $FINGERPRINT_TRUSTED_SOURCE in the lock file"

echo "--- Verifying CHECKSUM OpenPGP signature ---"
gpg --batch --quiet --import "$KEY_PATH"
set +e
gpg --batch --status-fd 3 --verify "$IMG_DIR/$CHECKSUM_FILE_NAME" \
    3> "$WORK/gpg-status.txt" 2> "$WORK/gpg-verify.txt"
gpg_rc=$?
set -e
cat "$WORK/gpg-verify.txt"
assert_eq "$gpg_rc" "0" "CHECKSUM signature verification exit code"
if grep -Eq '^\[GNUPG:\] (BADSIG|EXPKEYSIG|REVKEYSIG|ERRSIG)' "$WORK/gpg-status.txt"; then
    echo "ASSERTION FAILED: invalid or untrusted signature status in GNUPG status"
    cat "$WORK/gpg-status.txt"
    exit 1
fi
sig_fpr="$(awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $3; exit }' "$WORK/gpg-status.txt")"
assert_eq "$sig_fpr" "$SIGNING_KEY_FINGERPRINT" "CHECKSUM signature signing key fingerprint"

echo "--- Verifying image SHA-256 against the signed CHECKSUM ---"
expected_checksum="$(awk -v name="$IMAGE_NAME" \
    'index($0, "SHA256 (" name ") = ") == 1 { print $NF }' \
    "$IMG_DIR/$CHECKSUM_FILE_NAME" | tr -d '\r')"
assert_eq "$expected_checksum" "$SHA256" "SHA-256 in Fedora signed CHECKSUM matches pinned SHA-256"
(cd "$IMG_DIR" && sha256sum --ignore-missing -c "$CHECKSUM_FILE_NAME")
actual_sha="$(sha256sum "$IMG_DIR/$IMAGE_NAME" | awk '{ print $1 }')"
assert_eq "$actual_sha" "$SHA256" "Downloaded image SHA-256"

echo "--- Image format ---"
qemu-img info "$IMG_DIR/$IMAGE_NAME"

echo "RESULT: VERIFIED Fedora $FEDORA_RELEASE image $IMAGE_NAME sha256=$SHA256 signature=GOOD key=$SIGNING_KEY_FINGERPRINT"
