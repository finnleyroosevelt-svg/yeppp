#!/usr/bin/env bash
set -euo pipefail
nft delete table inet obsidian_test 2>/dev/null || true
echo "NFT_TEST_CLEANUP_OK"
