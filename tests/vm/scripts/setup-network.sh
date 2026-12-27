#!/usr/bin/env bash
# Create the isolated test network on the disposable GitHub runner.
#
# Topology:
#   QEMU guest test NIC (52:54:00:12:34:10, 192.0.2.10/24)
#       -> host TAP tap-obs0 (52:54:00:12:34:00)
#       -> bridge obsbr0 (52:54:00:12:34:ff)
#       -> veth pair veth-obs-host (52:54:00:12:34:01) /
#                    veth-obs-peer (52:54:00:12:34:02, 192.0.2.1/24)
#       -> network namespace obs-peer (peer TCP server 192.0.2.1:18080)
#
# The management NIC of the guest uses a separate QEMU user-mode NIC
# (52:54:00:aa:bb:01); it never crosses this bridge or TAP.
set -Eeuo pipefail

NETNS=obs-peer
BRIDGE=obsbr0
TAP=tap-obs0
VETH_HOST=veth-obs-host
VETH_PEER=veth-obs-peer

sudo ip netns del "$NETNS" 2>/dev/null || true
sudo ip link del "$TAP" 2>/dev/null || true
sudo ip link del "$BRIDGE" 2>/dev/null || true
sudo ip link del "$VETH_HOST" 2>/dev/null || true

# Keep the test bridge L2-only; avoid host FORWARD policy interference.
if [ -d /proc/sys/net/bridge ]; then
    sudo sysctl -q -w net.bridge.bridge-nf-call-iptables=0 \
        net.bridge.bridge-nf-call-ip6tables=0 \
        net.bridge.bridge-nf-call-arptables=0 2>/dev/null || true
fi

sudo ip netns add "$NETNS"

sudo ip link add "$BRIDGE" type bridge
sudo ip link set dev "$BRIDGE" address 52:54:00:12:34:ff
sudo ip link set "$BRIDGE" up

sudo ip link add "$VETH_HOST" type veth peer name "$VETH_PEER"
sudo ip link set dev "$VETH_HOST" address 52:54:00:12:34:01
sudo ip link set "$VETH_HOST" master "$BRIDGE"
sudo ip link set "$VETH_HOST" up

sudo ip link set "$VETH_PEER" netns "$NETNS"
sudo ip -n "$NETNS" link set lo up
sudo ip -n "$NETNS" link set dev "$VETH_PEER" address 52:54:00:12:34:02
sudo ip -n "$NETNS" addr add 192.0.2.1/24 dev "$VETH_PEER"
sudo ip -n "$NETNS" link set "$VETH_PEER" up

sudo ip tuntap add dev "$TAP" mode tap user "$(id -un)"
sudo ip link set dev "$TAP" address 52:54:00:12:34:00
sudo ip link set "$TAP" master "$BRIDGE"
sudo ip link set "$TAP" up

echo "NETWORK READY"
echo "  netns=$NETNS"
echo "  bridge=$BRIDGE mac=52:54:00:12:34:ff"
echo "  tap=$TAP mac=52:54:00:12:34:00"
echo "  veth_host=$VETH_HOST mac=52:54:00:12:34:01"
echo "  veth_peer=$VETH_PEER mac=52:54:00:12:34:02 ip=192.0.2.1/24"
echo "  guest_test_ip=192.0.2.10/24"
echo "  test_destination=192.0.2.1:18080"
echo "--- host tap ---"
ip -d link show "$TAP"
echo "--- peer namespace ---"
sudo ip -n "$NETNS" -4 addr show
sudo ip -n "$NETNS" link show
