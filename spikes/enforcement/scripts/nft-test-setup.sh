#!/usr/bin/env bash
set -euo pipefail
nft delete table inet obsidian_test 2>/dev/null || true
nft -f - <<'NFT'
table inet obsidian_test {
    set approved_marks {
        type mark
        flags timeout
    }
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 192.0.2.1 tcp dport 18080 socket mark @approved_marks counter accept
        ip daddr 192.0.2.1 tcp dport 18080 counter drop
    }
}
NFT
echo "NFT_TEST_SETUP_OK"
