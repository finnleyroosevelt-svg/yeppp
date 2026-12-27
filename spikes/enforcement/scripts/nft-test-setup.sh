#!/usr/bin/env bash
set -euo pipefail
nft delete table inet obsidian_test 2>/dev/null || true
nft add table inet obsidian_test
nft add set inet obsidian_test approved_marks '{ type mark; flags timeout; }'
nft add chain inet obsidian_test output '{ type filter hook output priority 0; policy accept; }'
nft add rule inet obsidian_test output ip daddr 192.0.2.1 tcp dport 18080 socket mark @approved_marks counter accept
nft add rule inet obsidian_test output ip daddr 192.0.2.1 tcp dport 18080 counter drop
echo "NFT_TEST_SETUP_OK"
