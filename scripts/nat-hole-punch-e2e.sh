#!/usr/bin/env bash
# End-to-end test: UDP hole punching & WireGuard Noise_IKpsk2 data transfer
# through real Linux kernel NATs (network namespaces + iptables MASQUERADE).
#
# Topology (5 namespaces, ZERO port forwards / ZERO DNAT on either NAT):
#
#   peerA (10.1.0.2) -- natA (10.1.0.1 / 192.168.100.2, MASQUERADE) --\
#                                                                        +-- wan (br-wan 192.168.100.1:
#   peerB (10.2.0.2) -- natB (10.2.0.1 / 192.168.100.3, MASQUERADE) --/     DERP relay + STUN + map HTTP)
#
# Tests:
#   1. Cone/MASQUERADE NAT <-> Cone/MASQUERADE NAT:
#      - `tailpeer tool ping --debug-path` asserts `path=direct-udp` with peerB's
#        NAT WAN IP (`192.168.100.3:<port>`), `state=DirectActive`, and `stun_responses>=1`.
#      - `tailpeer serve files` + `tailpeer cp` transfers a 128 KiB random binary
#        file over the hole-punched direct UDP WireGuard tunnel and verifies `cmp`.
#   2. Hard/Symmetric NAT (`iptables MASQUERADE --random-fully`) on natA <-> Cone NAT on natB:
#      - Verifies clean connectivity (direct UDP if punched or seamless DERP fallback)
#        and end-to-end file download byte-for-byte with zero hangs.
#   3. Negative control (UDP dropped on natA via iptables FORWARD DROP):
#      - `tailpeer tool ping --debug-path` reports `path=derp` and still succeeds.
#
# Usage (works unprivileged via `unshare -Urnm` when userns is enabled, or with `sudo`):
#   TAILPEER_BUILD_DIR=./build-dev ./scripts/nat-hole-punch-e2e.sh [--keep] [--check]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${TAILPEER_BUILD_DIR:-$REPO_ROOT/build-dev}"
BIN="${TAILPEER_BIN:-$BUILD_DIR/src/tailpeer}"
HELPER="${TAILPEER_HELPER:-$BUILD_DIR/src/tailpeer_local_services}"
KEEP=0
CHECK_ONLY=0
IN_UNSHARE="${TAILPEER_NETNS_IN_UNSHARE:-0}"

WAN_GW=192.168.100.1
WAN_A=192.168.100.2
WAN_B=192.168.100.3
LAN_A_NET=10.1.0.0/24
LAN_B_NET=10.2.0.0/24
PEER_A=10.1.0.2
PEER_B=10.2.0.2
NAT_A_LAN=10.1.0.1
NAT_B_LAN=10.2.0.1

NS_WAN=tp-e2e-wan
NS_A=tp-e2e-a
NS_B=tp-e2e-b
NS_NAT_A=tp-e2e-nat-a
NS_NAT_B=tp-e2e-nat-b

log() { printf '[nat-e2e] %s\n' "$*"; }
die() { printf '[nat-e2e] ERROR: %s\n' "$*" >&2; exit 1; }

ORIG_ARGS=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    --backend) shift 2 ;;
    --keep) KEEP=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) sed -n '2,27p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ -x "$BIN" ] || die "tailpeer binary not found/executable at $BIN (set TAILPEER_BUILD_DIR or TAILPEER_BIN)"
[ -x "$HELPER" ] || die "tailpeer_local_services binary not found/executable at $HELPER"
command -v ip >/dev/null || die "iproute2 ('ip') not found"
command -v iptables >/dev/null || die "iptables not found"

if [ "$CHECK_ONLY" = 1 ]; then
  if [ "$(id -u)" = 0 ]; then
    log "preflight OK (running as root; binary=$BIN helper=$HELPER)"
  elif command -v unshare >/dev/null && unshare -Urn true 2>/dev/null; then
    log "preflight OK (unprivileged unshare -Urnm available; binary=$BIN helper=$HELPER)"
  else
    log "preflight: need root or unprivileged 'unshare -Urn' (Ubuntu 24.04: allow userns via AppArmor/sysctl)"
  fi
  exit 0
fi

# Re-exec inside an isolated user+mount+net namespace if not already root.
if [ "$(id -u)" != 0 ]; then
  if [ "$IN_UNSHARE" = 0 ] && command -v unshare >/dev/null && unshare -Urn true 2>/dev/null; then
    exec unshare -Urnm env TAILPEER_NETNS_IN_UNSHARE=1 TAILPEER_BUILD_DIR="$BUILD_DIR" \
      TAILPEER_BIN="$BIN" TAILPEER_HELPER="$HELPER" "${BASH_SOURCE[0]}" "${ORIG_ARGS[@]}"
  fi
  die "need root or unprivileged 'unshare -Urnm' to create Linux network namespaces"
fi

if [ "$IN_UNSHARE" = 1 ]; then
  mkdir -p /run/netns
  mount -t tmpfs tmpfs /run/netns
fi

LOG_DIR="$(mktemp -d /tmp/tailpeer-nat-e2e.XXXXXX)"
PIDS=()

cleanup() {
  if [ "$KEEP" = 1 ]; then
    log "--keep set: leaving namespaces/processes in place (logs in $LOG_DIR)"
    return
  fi
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  for ns in "$NS_A" "$NS_B" "$NS_NAT_A" "$NS_NAT_B" "$NS_WAN"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  log "cleaned up (logs kept in $LOG_DIR)"
}
trap cleanup EXIT

wait_for_pattern() {
  local file="$1" pattern="$2" tries="${3:-80}"
  for _ in $(seq 1 "$tries"); do
    if grep -q "$pattern" "$file" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  cat "$file" >&2 || true
  die "timed out waiting for '$pattern' in $file"
}

setup_netns() {
  for ns in "$NS_WAN" "$NS_A" "$NS_B" "$NS_NAT_A" "$NS_NAT_B"; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"
  done

  ip link add veth-a type veth peer name veth-nat-a-lan
  ip link add veth-b type veth peer name veth-nat-b-lan
  ip link add veth-nat-a-wan type veth peer name veth-wan-a
  ip link add veth-nat-b-wan type veth peer name veth-wan-b

  ip link set veth-a netns "$NS_A"
  ip link set veth-nat-a-lan netns "$NS_NAT_A"
  ip link set veth-b netns "$NS_B"
  ip link set veth-nat-b-lan netns "$NS_NAT_B"
  ip link set veth-nat-a-wan netns "$NS_NAT_A"
  ip link set veth-wan-a netns "$NS_WAN"
  ip link set veth-nat-b-wan netns "$NS_NAT_B"
  ip link set veth-wan-b netns "$NS_WAN"

  # WAN switch (bridge joining natA WAN and natB WAN) + DERP/STUN host at 192.168.100.1
  ip netns exec "$NS_WAN" ip link set lo up
  ip netns exec "$NS_WAN" ip link add br-wan type bridge
  ip netns exec "$NS_WAN" ip addr add "$WAN_GW/24" dev br-wan
  ip netns exec "$NS_WAN" ip link set veth-wan-a master br-wan
  ip netns exec "$NS_WAN" ip link set veth-wan-b master br-wan
  ip netns exec "$NS_WAN" ip link set veth-wan-a up
  ip netns exec "$NS_WAN" ip link set veth-wan-b up
  ip netns exec "$NS_WAN" ip link set br-wan up

  # peer A
  ip netns exec "$NS_A" ip link set lo up
  ip netns exec "$NS_A" ip addr add "$PEER_A/24" dev veth-a
  ip netns exec "$NS_A" ip link set veth-a up
  ip netns exec "$NS_A" ip route add default via "$NAT_A_LAN"

  # peer B
  ip netns exec "$NS_B" ip link set lo up
  ip netns exec "$NS_B" ip addr add "$PEER_B/24" dev veth-b
  ip netns exec "$NS_B" ip link set veth-b up
  ip netns exec "$NS_B" ip route add default via "$NAT_B_LAN"

  # NAT A (standard stateful Linux NAT firewall + MASQUERADE, zero port forwards).
  # Dropping NEW packets arriving on the WAN interface matches real routers and
  # prevents unconfirmed local-INPUT packets from confirming into nf_conntrack.
  ip netns exec "$NS_NAT_A" ip link set lo up
  ip netns exec "$NS_NAT_A" ip addr add "$NAT_A_LAN/24" dev veth-nat-a-lan
  ip netns exec "$NS_NAT_A" ip addr add "$WAN_A/24" dev veth-nat-a-wan
  ip netns exec "$NS_NAT_A" ip link set veth-nat-a-lan up
  ip netns exec "$NS_NAT_A" ip link set veth-nat-a-wan up
  ip netns exec "$NS_NAT_A" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_NAT_A" iptables -A INPUT -i veth-nat-a-wan -m conntrack --ctstate NEW -j DROP
  ip netns exec "$NS_NAT_A" iptables -A FORWARD -i veth-nat-a-wan -m conntrack --ctstate NEW -j DROP
  ip netns exec "$NS_NAT_A" iptables -t nat -A POSTROUTING -s "$LAN_A_NET" -o veth-nat-a-wan -j MASQUERADE

  # NAT B (standard stateful Linux NAT firewall + MASQUERADE, zero port forwards)
  ip netns exec "$NS_NAT_B" ip link set lo up
  ip netns exec "$NS_NAT_B" ip addr add "$NAT_B_LAN/24" dev veth-nat-b-lan
  ip netns exec "$NS_NAT_B" ip addr add "$WAN_B/24" dev veth-nat-b-wan
  ip netns exec "$NS_NAT_B" ip link set veth-nat-b-lan up
  ip netns exec "$NS_NAT_B" ip link set veth-nat-b-wan up
  ip netns exec "$NS_NAT_B" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_NAT_B" iptables -A INPUT -i veth-nat-b-wan -m conntrack --ctstate NEW -j DROP
  ip netns exec "$NS_NAT_B" iptables -A FORWARD -i veth-nat-b-wan -m conntrack --ctstate NEW -j DROP
  ip netns exec "$NS_NAT_B" iptables -t nat -A POSTROUTING -s "$LAN_B_NET" -o veth-nat-b-wan -j MASQUERADE

  log "5-namespace Linux NAT topology up (peerA=$PEER_A -> natA=$WAN_A <-> wan=$WAN_GW <-> natB=$WAN_B <- peerB=$PEER_B)"
}

check_path_line() {
  local file="$1" expected="$2" label="$3"
  local line
  line="$(grep -o 'path=[a-z-]* endpoint=[^ ]* state=[A-Za-z]* direct_sends=[0-9]* derp_fallback_sends=[0-9]*.*' "$file" | head -1)"
  [ -n "$line" ] || die "no debug path line in $file: $(cat "$file")"
  log "$label: $line" >&2
  echo "$line" | grep -q "path=$expected" || die "$label: expected path=$expected, got: $line"
  echo "$line"
}

setup_netns

# Start DERP + STUN + map HTTP server on WAN (192.168.100.1)
ip netns exec "$NS_WAN" "$HELPER" --bind "$WAN_GW" >"$LOG_DIR/wan-helper.log" 2>&1 &
PIDS+=($!)
wait_for_pattern "$LOG_DIR/wan-helper.log" '^MAP_URL=' 50
MAP_URL="$(grep -o 'http://[^ ]*' "$LOG_DIR/wan-helper.log" | head -1)"
log "WAN DERP+STUN map: $MAP_URL"

# Prepare file payload on peerB
mkdir -p "$LOG_DIR/serve-root" "$LOG_DIR/downloads"
head -c 131072 /dev/urandom >"$LOG_DIR/serve-root/payload.bin"

# Start tailpeer files server behind natB (no port forwards!)
ip netns exec "$NS_B" "$BIN" serve files "$LOG_DIR/serve-root" --derp-map "$MAP_URL" >"$LOG_DIR/serve-b.log" 2>&1 &
PIDS+=($!)
wait_for_pattern "$LOG_DIR/serve-b.log" 'server address: tc' 80
TC="$(grep -o 'tc[A-Za-z0-9_-]\{20,\}' "$LOG_DIR/serve-b.log" | head -1)"
[ -n "$TC" ] || die "could not extract tc address"
log "peerB server address: $TC"

# 1. Cone/MASQUERADE NAT <-> Cone/MASQUERADE NAT: hole punch to direct UDP
ip netns exec "$NS_A" env TAILPEER_ALLOW_INSECURE_FOR_TESTS=1 \
  timeout 25 "$BIN" tool ping --timeout 15 "$TC" --debug-path >"$LOG_DIR/ping-cone.log" 2>&1 \
  || die "ping failed (see $LOG_DIR/ping-cone.log)"
PING_LINE="$(check_path_line "$LOG_DIR/ping-cone.log" direct-udp "1) Cone NAT <-> Cone NAT")"
echo "$PING_LINE" | grep -q "endpoint=${WAN_B}:" || die "expected peerB NAT WAN IP $WAN_B, got: $PING_LINE"
echo "$PING_LINE" | grep -q "stun_responses=[1-9]" || die "expected stun_responses>=1, got: $PING_LINE"

# 1b. Transfer 128 KiB file over WireGuard Noise_IKpsk2 tunnel across both kernel NATs
ip netns exec "$NS_A" env TAILPEER_ALLOW_INSECURE_FOR_TESTS=1 \
  timeout 25 "$BIN" cp "${TC}:payload.bin" "$LOG_DIR/downloads/payload-cone.bin" >"$LOG_DIR/cp-cone.log" 2>&1 \
  || die "cp over NAT failed (see $LOG_DIR/cp-cone.log)"
cmp "$LOG_DIR/serve-root/payload.bin" "$LOG_DIR/downloads/payload-cone.bin" \
  || die "downloaded file mismatch over Cone NAT"
log "1b) 128 KiB WireGuard cp download across two Linux kernel NATs verified byte-for-byte OK"

# 2. Hard/Symmetric NAT (--random-fully) on natA <-> Cone NAT on natB
ip netns exec "$NS_NAT_A" iptables -t nat -F POSTROUTING
ip netns exec "$NS_NAT_A" iptables -t nat -A POSTROUTING -s "$LAN_A_NET" -o veth-nat-a-wan -j MASQUERADE --random-fully
ip netns exec "$NS_A" env TAILPEER_ALLOW_INSECURE_FOR_TESTS=1 \
  timeout 25 "$BIN" tool ping --timeout 15 "$TC" --debug-path >"$LOG_DIR/ping-sym.log" 2>&1 \
  || die "ping under --random-fully failed (see $LOG_DIR/ping-sym.log)"
SYM_LINE="$(grep -o 'path=[a-z-]* endpoint=[^ ]* state=[A-Za-z]*.*' "$LOG_DIR/ping-sym.log" | head -1)"
log "2) Random-port Symmetric NAT (natA --random-fully) <-> Cone NAT (natB): $SYM_LINE"
ip netns exec "$NS_A" env TAILPEER_ALLOW_INSECURE_FOR_TESTS=1 \
  timeout 25 "$BIN" cp "${TC}:payload.bin" "$LOG_DIR/downloads/payload-sym.bin" >"$LOG_DIR/cp-sym.log" 2>&1 \
  || die "cp under --random-fully failed (see $LOG_DIR/cp-sym.log)"
cmp "$LOG_DIR/serve-root/payload.bin" "$LOG_DIR/downloads/payload-sym.bin" \
  || die "downloaded file mismatch under --random-fully"
log "2b) 128 KiB WireGuard cp download under --random-fully verified byte-for-byte OK"

# 3. Negative control: drop all UDP forwarding on natA -> must fall back cleanly to DERP
ip netns exec "$NS_NAT_A" iptables -A FORWARD -o veth-nat-a-wan -p udp -j DROP
ip netns exec "$NS_NAT_A" iptables -A FORWARD -i veth-nat-a-wan -p udp -j DROP
ip netns exec "$NS_A" env TAILPEER_ALLOW_INSECURE_FOR_TESTS=1 \
  timeout 25 "$BIN" tool ping --timeout 15 "$TC" --debug-path >"$LOG_DIR/ping-blocked.log" 2>&1 \
  || die "negative control ping over DERP failed (see $LOG_DIR/ping-blocked.log)"
check_path_line "$LOG_DIR/ping-blocked.log" derp "3) Negative control (UDP blocked on natA)" >/dev/null

log "ALL LINUX NETNS NAT HOLE-PUNCHING E2E CHECKS PASSED"
