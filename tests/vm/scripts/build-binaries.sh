#!/usr/bin/env bash
# Build the tiny C test client (two distinct builds, X and Y) and peer server.
set -Eeuo pipefail

OUT="${1:?usage: build-binaries.sh <output-dir>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SRC="$ROOT/tests/vm/src"
mkdir -p "$OUT"

gcc -static -O2 -Wall -Wextra -Werror -DCLIENT_ID='"X"' \
    "$SRC/test-client.c" -o "$OUT/X"
gcc -static -O2 -Wall -Wextra -Werror -DCLIENT_ID='"Y"' \
    "$SRC/test-client.c" -o "$OUT/Y"
gcc -O2 -Wall -Wextra -Werror \
    "$SRC/test-server.c" -o "$OUT/test-server"

strip "$OUT/X" "$OUT/Y" "$OUT/test-server" 2>/dev/null || true
chmod 0755 "$OUT/X" "$OUT/Y" "$OUT/test-server"

echo "--- Built test binaries ---"
file "$OUT/X" "$OUT/Y" "$OUT/test-server"
sha256sum "$OUT/X" "$OUT/Y" "$OUT/test-server"
