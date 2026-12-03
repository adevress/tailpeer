#!/usr/bin/env bash
# Advanced end-to-end test: UDP hole punching through real NATs.
#
# Topology (backend "netns", needs root; backend "docker", needs a docker daemon):
#
#   peerA (10.1.0.2) -- natA (10.1.0.1 / 192.168.100.2, MASQUERADE) --\
#                                                                        +-- wan 192.168.100.0/24
#   peerB (10.2.0.2) -- natB (10.2.0.1 / 192.168.100.3, MASQUERADE,    --/
#                        DNAT 3479/tcp + 3478/udp -> 10.2.0.2)
#
#   natA also runs a standalone STUN responder (`tailpeer stun 3478`) so peerB
#   can learn its reflexive address 192.168.100.3:<port>; peerA learns its own
#   192.168.100.2:<port> via peerB's STUN responder (DNAT'd 3478/udp).
#
# peerB runs `tailpeer serve 3479 --advertise-host 192.168.100.3 --stun-port 3478
# --stun-server 192.168.100.2:3478` (DERP + STUN + TCP echo). peerA runs
# `tailpeer ping --debug-path <tc-addr>` and `tailpeer echo ... --debug-path`.
#
# The internal debug flag (--debug-path / TAILPEER_DEBUG_PATH=1) makes the CLI
# print a machine-readable line after the operation:
#   path=direct-udp|derp endpoint=<ip:port> state=<...> direct_sends=<n> derp_fallback_sends=<n> ...
# This script asserts:
#   1. ping  reports path=direct-udp with a 192.168.100.x (NAT'd public) endpoint
#   2. echo  returns the payload AND reports path=direct-udp with direct_sends>0
#      and derp_fallback_sends=0 (all data over the punched UDP path)
#   3. negative control: with UDP forwarding dropped on natA, a fresh client
#      reports path=derp (the debug flag really reflects the path)
#
# Usage:
#   sudo ./scripts/nat-hole-punch-e2e.sh [--backend netns|docker|auto] [--keep] [--check]
#   TAILPEER_BIN=/path/to/tailpeer ./scripts/nat-hole-punch-e2e.sh ...
#
# --check only runs the preflight and prints the plan (works unprivileged).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${TAILPEER_BIN:-$REPO_ROOT/build-test/src/tailpeer}"
BACKEND="auto"
KEEP=0
CHECK_ONLY=0

DERP_PORT=3479
STUN_PORT=3478
WAN_NET=192.168.100.0/24
WAN_A=192.168.100.2
WAN_B=192.168.100.3
LAN_A_NET=10.1.0.0/24
LAN_B_NET=10.2.0.0/24
PEER_A=10.1.0.2
PEER_B=10.2.0.2
NAT_A_LAN=10.1.0.1
NAT_B_LAN=10.2.0.1

NS_A=tp-e2e-a
NS_B=tp-e2e-b
NS_NAT_A=tp-e2e-nat-a
NS_NAT_B=tp-e2e-nat-b

LOG_DIR="$(mktemp -d /tmp/tailpeer-nat-e2e.XXXXXX)"
PIDS=()

log() { printf '[nat-e2e] %s\n' "$*"; }
die() { printf '[nat-e2e] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
  if [ "$KEEP" = 1 ]; then
    log "--keep set: leaving namespaces/processes in place (logs in $LOG_DIR)"
    return
  fi
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  if [ "${BACKEND_RESOLVED:-}" = "netns" ]; then
    for ns in "$NS_A" "$NS_B" "$NS_NAT_A" "$NS_NAT_B"; do
      ip netns del "$ns" 2>/dev/null || true
    done
    ip link del veth-e2e-a 2>/dev/null || true
    ip link del veth-e2e-b 2>/dev/null || true
    ip link del veth-e2e-wan-a 2>/dev/null || true
  elif [ "${BACKEND_RESOLVED:-}" = "docker" ]; then
    for c in tp-e2e-peer-a tp-e2e-peer-b tp-e2e-stun; do
      docker rm -f "$c" 2>/dev/null || true
    done
    docker network rm tp-e2e-a tp-e2e-b tp-e2e-wan 2>/dev/null || true
    # remove the host DNAT rule if we added it
    iptables -t nat -D PREROUTING -d "$HOST_WAN_IP" -p tcp --dport "$DERP_PORT" -j DNAT --to-destination "$PEER_B:$DERP_PORT" 2>/dev/null || true
  fi
  log "cleaned up (logs kept in $LOG_DIR)"
}
trap cleanup EXIT

usage() {
  sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --backend) BACKEND="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

preflight() {
  [ -x "$BIN" ] || die "tailpeer binary not found/executable at $BIN (build it or set TAILPEER_BIN)"
  if [ "$BACKEND" = "auto" ] || [ "$BACKEND" = "netns" ]; then
    if [ "$(id -u)" = 0 ] && command -v ip >/dev/null && command -v iptables >/dev/null; then
      BACKEND_RESOLVED=netns
    elif [ "$BACKEND" = "netns" ]; then
      die "backend netns requires root (ip netns + iptables)"
    fi
  fi
  if [ -z "${BACKEND_RESOLVED:-}" ] && { [ "$BACKEND" = "auto" ] || [ "$BACKEND" = "docker" ]; }; then
    if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
      BACKEND_RESOLVED=docker
    elif [ "$BACKEND" = "docker" ]; then
      die "backend docker requires a running docker daemon"
    fi
  fi
  if [ -z "${BACKEND_RESOLVED:-}" ]; then
    if [ "$CHECK_ONLY" = 1 ]; then
      BACKEND_RESOLVED="(none available here: need root for 'ip netns', or a running docker daemon)"
      log "backend: $BACKEND_RESOLVED"
      log "bwrap cannot build routed/NAT topologies without user namespaces; on a normal host run: sudo $0"
      return 0
    fi
    die "no usable backend: need root for 'ip netns' (netns) or a running docker daemon. bwrap cannot build routed/NAT topologies without user namespaces; use: sudo $0"
  fi
  log "backend: $BACKEND_RESOLVED  binary: $BIN"
}

# ---------------------------------------------------------------------------
# Backend: ip netns (root)
# ---------------------------------------------------------------------------
setup_netns() {
  for ns in "$NS_A" "$NS_B" "$NS_NAT_A" "$NS_NAT_B"; do
    ip netns add "$ns"
  done
  ip link add veth-e2e-a type veth peer name veth-e2e-nat-a
  ip link add veth-e2e-b type veth peer name veth-e2e-nat-b
  ip link add veth-e2e-wan-a type veth peer name veth-e2e-wan-b
  ip link set veth-e2e-a netns "$NS_A"
  ip link set veth-e2e-nat-a netns "$NS_NAT_A"
  ip link set veth-e2e-b netns "$NS_B"
  ip link set veth-e2e-nat-b netns "$NS_NAT_B"
  ip link set veth-e2e-wan-a netns "$NS_NAT_A"
  ip link set veth-e2e-wan-b netns "$NS_NAT_B"

  # peer A
  ip netns exec "$NS_A" ip link set lo up
  ip netns exec "$NS_A" ip addr add "$PEER_A/24" dev veth-e2e-a
  ip netns exec "$NS_A" ip link set veth-e2e-a up
  ip netns exec "$NS_A" ip route add default via "$NAT_A_LAN"
  # peer B
  ip netns exec "$NS_B" ip link set lo up
  ip netns exec "$NS_B" ip addr add "$PEER_B/24" dev veth-e2e-b
  ip netns exec "$NS_B" ip link set veth-e2e-b up
  ip netns exec "$NS_B" ip route add default via "$NAT_B_LAN"
  # NAT A
  ip netns exec "$NS_NAT_A" ip link set lo up
  ip netns exec "$NS_NAT_A" ip addr add "$NAT_A_LAN/24" dev veth-e2e-nat-a
  ip netns exec "$NS_NAT_A" ip addr add "$WAN_A/24" dev veth-e2e-wan-a
  ip netns exec "$NS_NAT_A" ip link set veth-e2e-nat-a up
  ip netns exec "$NS_NAT_A" ip link set veth-e2e-wan-a up
  ip netns exec "$NS_NAT_A" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_NAT_A" iptables -t nat -A POSTROUTING -s "$LAN_A_NET" -o veth-e2e-wan-a -j MASQUERADE
  # NAT B (+ port forwards to peer B for DERP/STUN, + hairpin for B's own STUN)
  ip netns exec "$NS_NAT_B" ip link set lo up
  ip netns exec "$NS_NAT_B" ip addr add "$NAT_B_LAN/24" dev veth-e2e-nat-b
  ip netns exec "$NS_NAT_B" ip addr add "$WAN_B/24" dev veth-e2e-wan-b
  ip netns exec "$NS_NAT_B" ip link set veth-e2e-nat-b up
  ip netns exec "$NS_NAT_B" ip link set veth-e2e-wan-b up
  ip netns exec "$NS_NAT_B" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_NAT_B" iptables -t nat -A POSTROUTING -s "$LAN_B_NET" -o veth-e2e-wan-b -j MASQUERADE
  ip netns exec "$NS_NAT_B" iptables -t nat -A PREROUTING -i veth-e2e-wan-b -d "$WAN_B" -p tcp --dport "$DERP_PORT" -j DNAT --to-destination "$PEER_B:$DERP_PORT"
  ip netns exec "$NS_NAT_B" iptables -t nat -A PREROUTING -i veth-e2e-wan-b -d "$WAN_B" -p udp --dport "$STUN_PORT" -j DNAT --to-destination "$PEER_B:$STUN_PORT"
  ip netns exec "$NS_NAT_B" iptables -t nat -A POSTROUTING -s "$LAN_B_NET" -d "$PEER_B" -p udp --dport "$STUN_PORT" -j MASQUERADE
  log "netns topology up"
}

run_netns() {
  setup_netns
  # STUN responder on natA's WAN address, so peerB can learn 192.168.100.3:<port>.
  ip netns exec "$NS_NAT_A" "$BIN" stun "$STUN_PORT" >"$LOG_DIR/stun-nat-a.log" 2>&1 &
  PIDS+=($!)
  # tailpeer server (DERP+STUN+echo) in peer B, behind natB with DNAT.
  ip netns exec "$NS_B" "$BIN" serve "$DERP_PORT" --advertise-host "$WAN_B" --stun-port "$STUN_PORT" \
      --stun-server "$WAN_A:$STUN_PORT" >"$LOG_DIR/serve-b.log" 2>&1 &
  PIDS+=($!)
  wait_for_addr "$LOG_DIR/serve-b.log"
}

# ---------------------------------------------------------------------------
# Backend: docker (daemon). The docker host acts as the WAN; each peer sits on
# its own bridge (docker's per-bridge MASQUERADE is the NAT). The host runs the
# STUN responder; DERP is DNAT'd to the peer-b container.
# ---------------------------------------------------------------------------
setup_docker() {
  command -v docker >/dev/null || die "docker not available"
  docker info >/dev/null 2>&1 || die "docker daemon not reachable"
  HOST_WAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -1)"
  [ -n "${HOST_WAN_IP:-}" ] || HOST_WAN_IP="$(hostname -I | awk '{print $1}')"
  docker network create tp-e2e-a --subnet "$LAN_A_NET" >/dev/null
  docker network create tp-e2e-b --subnet "$LAN_B_NET" >/dev/null
  # shell image: alpine runs the nix-linked binary fine because /nix/store is
  # bind-mounted (the binary's PT_INTERP lives there). Override with
  # TAILPEER_E2E_IMAGE if you have a preferred image.
  local image="${TAILPEER_E2E_IMAGE:-alpine:latest}"
  local vols=(-v "$BIN:/tailpeer:ro" -v /nix/store:/nix/store:ro)
  docker run -d --name tp-e2e-peer-a --network tp-e2e-a --ip "$PEER_A" "${vols[@]}" "$image" sleep infinity >/dev/null
  docker run -d --name tp-e2e-peer-b --network tp-e2e-b --ip "$PEER_B" "${vols[@]}" "$image" sleep infinity >/dev/null
  # STUN responder on the host (peers STUN the host WAN address -> their own
  # docker MASQUERADE mapping is reported back).
  "$BIN" stun "$STUN_PORT" >"$LOG_DIR/stun-host.log" 2>&1 &
  PIDS+=($!)
  # DNAT the DERP port on the host WAN IP to the peer-b container.
  iptables -t nat -A PREROUTING -d "$HOST_WAN_IP" -p tcp --dport "$DERP_PORT" -j DNAT --to-destination "$PEER_B:$DERP_PORT"
  # start the tailpeer server in peer-b
  docker exec -d tp-e2e-peer-b /tailpeer serve "$DERP_PORT" --advertise-host "$HOST_WAN_IP" \
      --stun-port "$STUN_PORT" --stun-server "$HOST_WAN_IP:$STUN_PORT" >"$LOG_DIR/serve-b.log" 2>&1
  wait_for_addr "$LOG_DIR/serve-b.log"
}

run_docker() {
  setup_docker
}

# ---------------------------------------------------------------------------
# Shared driver
# ---------------------------------------------------------------------------
wait_for_addr() {
  local logfile="$1"
  for _ in $(seq 1 50); do
    if grep -q 'server address: tc' "$logfile" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  die "server did not print a tc address (see $logfile)"
}

extract_addr() {
  grep -o 'tc[A-Za-z0-9_-]\{20,\}' "$1" | head -1
}

run_in_peer_a() {
  if [ "$BACKEND_RESOLVED" = "netns" ]; then
    ip netns exec "$NS_A" "$BIN" "$@"
  else
    docker exec tp-e2e-peer-a /tailpeer "$@"
  fi
}

check_path_line() {
  # $1 = output file, $2 = expected path= value, $3 = description
  local line
  line="$(grep -o 'path=[a-z-]* endpoint=[^ ]* state=[A-Za-z]* direct_sends=[0-9]* derp_fallback_sends=[0-9]*' "$1" | head -1)"
  [ -n "$line" ] || die "no debug path line in $1 (see $LOG_DIR): $(cat "$1")"
  log "$3: $line"
  echo "$line" | grep -q "path=$2" || die "$3: expected path=$2, got: $line"
  echo "$line"
}

main() {
  preflight
  if [ "$CHECK_ONLY" = 1 ]; then
    log "preflight OK (backend=$BACKEND_RESOLVED). Would build the NAT topology and run:"
    log "  peerB: tailpeer serve $DERP_PORT --advertise-host <wanB> --stun-port $STUN_PORT --stun-server <wanA>:$STUN_PORT"
    log "  peerA: tailpeer ping <tc> --debug-path      -> expect path=direct-udp endpoint=192.168.100.x"
    log "  peerA: tailpeer echo <tc> 1234 msg --debug-path -> expect echo + direct_sends>0 derp_fallback_sends=0"
    log "  negative control (UDP dropped on natA):    -> expect path=derp"
    return 0
  fi

  if [ "$BACKEND_RESOLVED" = "netns" ]; then run_netns; else run_docker; fi
  TC="$(extract_addr "$LOG_DIR/serve-b.log")"
  [ -n "$TC" ] || die "could not extract tc address"
  log "server address: $TC"

  # 1. ping with the debug flag: hole punch must establish a direct UDP path
  #    whose endpoint is the NAT'd public address (not a 10.x private one).
  run_in_peer_a ping "$TC" --debug-path >"$LOG_DIR/ping-a.log" 2>&1 || die "ping failed (see $LOG_DIR/ping-a.log)"
  PING_LINE="$(check_path_line "$LOG_DIR/ping-a.log" direct-udp "ping --debug-path")"
  echo "$PING_LINE" | grep -q "endpoint=192\.168\.100\." || die "ping endpoint is not a NAT'd public address: $PING_LINE"
  echo "$PING_LINE" | grep -q "stun_responses=[1-9]" && log "STUN reflexive discovery confirmed on the client" \
    || log "note: stun_responses=0 on client (loopback-skip is expected only on 127.x; here it should be >0)"

  # 2. echo (TCP overlay) with the debug flag: data must ride the direct UDP path.
  run_in_peer_a echo "$TC" 1234 "nat-punch-pong" --debug-path >"$LOG_DIR/echo-a.log" 2>&1 || die "echo failed (see $LOG_DIR/echo-a.log)"
  grep -q "nat-punch-pong" "$LOG_DIR/echo-a.log" || die "echo payload not returned (see $LOG_DIR/echo-a.log)"
  ECHO_LINE="$(check_path_line "$LOG_DIR/echo-a.log" direct-udp "echo --debug-path")"
  echo "$ECHO_LINE" | grep -qE "direct_sends=[1-9]" || die "echo data did not go direct: $ECHO_LINE"
  echo "$ECHO_LINE" | grep -q "derp_fallback_sends=0" || die "echo used the DERP fallback: $ECHO_LINE"
  log "echo round-trip OK and fully on direct UDP (direct_sends>0, derp_fallback_sends=0)"

  # 3. negative control: drop UDP forwarding on natA -> fresh client must stay on DERP.
  if [ "$BACKEND_RESOLVED" = "netns" ]; then
    ip netns exec "$NS_NAT_A" iptables -A FORWARD -o veth-e2e-wan-a -p udp -j DROP
  else
    # docker: drop UDP forwarded from peer A's bridge subnet at the host
    iptables -A FORWARD -s "$LAN_A_NET" -p udp -j DROP
  fi
  sleep 1
  run_in_peer_a ping "$TC" --debug-path >"$LOG_DIR/ping-blocked.log" 2>&1 || true
  check_path_line "$LOG_DIR/ping-blocked.log" derp "negative control (UDP blocked)" >/dev/null
  if [ "$BACKEND_RESOLVED" = "netns" ]; then
    ip netns exec "$NS_NAT_A" iptables -D FORWARD -o veth-e2e-wan-a -p udp -j DROP
  else
    iptables -D FORWARD -s "$LAN_A_NET" -p udp -j DROP 2>/dev/null || true
  fi
  log "negative control OK: with UDP blocked the debug flag reports path=derp"

  log "PASS: tailpeer ping-pong between two NAT'd namespaces runs over direct UDP (hole punched), DERP only as control/fallback"
}

main "$@"
