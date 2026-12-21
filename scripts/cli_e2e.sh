#!/usr/bin/env bash
# End-to-end CLI tests through a hermetic loopback DERP relay, with a
# userspace NAT emulator (stateful UDP proxy) for hole punching and a
# drop-inbound negative control.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${TAILPEER_BUILD_DIR:-$ROOT/build-agent}"
BIN="${TAILPEER_BIN:-$BUILD_DIR/src/tailpeer}"
HELPER="${TAILPEER_HELPER:-$BUILD_DIR/src/tailpeer_local_services}"
ECHO_CLIENT="${TAILPEER_ECHO_CLIENT:-$BUILD_DIR/src/listen_connect_client}"
PROXY="$ROOT/scripts/nat_proxy.py"

[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }
[ -x "$HELPER" ] || { echo "missing $HELPER" >&2; exit 1; }

TMP="$(mktemp -d /tmp/tailpeer-cli-e2e.XXXXXX)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

wait_for_pattern() {
  local file="$1" pattern="$2" tries="${3:-80}"
  for _ in $(seq 1 "$tries"); do
    if grep -q "$pattern" "$file" 2>/dev/null; then return 0; fi
    sleep 0.1
  done
  echo "timed out waiting for '$pattern' in $file" >&2
  cat "$file" >&2 || true
  return 1
}

log() { printf '[cli-e2e] %s\n' "$*"; }

# Local DERP relay + DERP map HTTP server
"$HELPER" > "$TMP/helper.log" 2>&1 &
PIDS+=($!)
wait_for_pattern "$TMP/helper.log" '^MAP_URL=' 50
MAP_URL="$(grep -o 'http://[^ ]*' "$TMP/helper.log" | head -1)"
log "local DERP map: $MAP_URL"

NAT_A_INTERNAL=41001
NAT_A_PUBLIC=42001
NAT_B_INTERNAL=41002
NAT_B_PUBLIC=42002
start_proxies() {
  python3 "$PROXY" --internal-port "$NAT_A_INTERNAL" --public-port "$NAT_A_PUBLIC" > "$TMP/proxy-a.log" 2>&1 &
  PROXY_A_PID=$!
  PIDS+=($PROXY_A_PID)
  python3 "$PROXY" --internal-port "$NAT_B_INTERNAL" --public-port "$NAT_B_PUBLIC" > "$TMP/proxy-b.log" 2>&1 &
  PROXY_B_PID=$!
  PIDS+=($PROXY_B_PID)
  sleep 0.2
}
stop_proxy_a() {
  kill "$PROXY_A_PID" 2>/dev/null || true
  wait "$PROXY_A_PID" 2>/dev/null || true
}

start_proxies

# 1) tool stun
"$BIN" tool stun 45678 > "$TMP/stun.log" 2>&1 &
PIDS+=($!)
wait_for_pattern "$TMP/stun.log" 'stun: listening on 0.0.0.0:45678' 30
log "tool stun OK"
pkill -f "tailpeer tool stun 45678" 2>/dev/null || true

# 2) serve [echo] + echo demo client through NAT
TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_B_INTERNAL" "$BIN" serve --port 4321 --derp-map "$MAP_URL" > "$TMP/serve-echo.log" 2>&1 &
SERVE_ECHO_PID=$!
PIDS+=($SERVE_ECHO_PID)
wait_for_pattern "$TMP/serve-echo.log" 'server address: tc' 80
ECHO_ADDR="$(grep -o 'tc[A-Za-z0-9_-]*' "$TMP/serve-echo.log" | head -1)"
if [ -x "$ECHO_CLIENT" ]; then
  timeout 20 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$ECHO_CLIENT" "$ECHO_ADDR" 4321 "echo-nat" > "$TMP/echo-client.log" 2>&1
  grep -q 'echoed back: echo-nat' "$TMP/echo-client.log"
  log "serve + listen_connect_client echo over NAT OK"
else
  timeout 20 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" tool ping "$ECHO_ADDR" > "$TMP/ping-echo.log" 2>&1
  grep -q '^ping:' "$TMP/ping-echo.log"
  log "serve ping over NAT OK"
fi

# 3) parse + tool ping --debug-path over NAT (hole punching)
mkdir -p "$TMP/root" "$TMP/local"
printf 'hello cli e2e\n' > "$TMP/root/hello.txt"
head -c 70000 /dev/urandom > "$TMP/root/big.bin"
TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_B_INTERNAL" "$BIN" serve files "$TMP/root" --region 1 --derp-map-url "$MAP_URL" > "$TMP/serve-files.log" 2>&1 &
SERVE_FILES_PID=$!
PIDS+=($SERVE_FILES_PID)
wait_for_pattern "$TMP/serve-files.log" 'server address: tc' 80
ADDR="$(grep -o 'tc[A-Za-z0-9_-]*' "$TMP/serve-files.log" | head -1)"

"$BIN" parse "$ADDR" > "$TMP/parse.log"
grep -q 'ServerPublic' "$TMP/parse.log"
log "parse OK"

timeout 25 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" tool ping --timeout 15 "$ADDR" --debug-path > "$TMP/ping-direct.log" 2>&1
grep -q '^ping:' "$TMP/ping-direct.log"
grep -q "path=direct-udp endpoint=127.0.0.1:$NAT_B_PUBLIC" "$TMP/ping-direct.log"
grep -q 'stun_responses=[1-9]' "$TMP/ping-direct.log"
log "tool ping direct UDP hole punch through emulated NAT OK: $(grep '^path=' "$TMP/ping-direct.log")"

# 4) ls / cp download / cp upload rejection over NAT
timeout 25 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" ls -l "$ADDR" > "$TMP/ls.log" 2>&1
grep -q 'hello.txt' "$TMP/ls.log"
grep -q 'big.bin' "$TMP/ls.log"
log "ls OK"
timeout 25 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" cp "$ADDR:big.bin" "$TMP/local/big.bin" > "$TMP/cp-down.log" 2>&1
cmp "$TMP/root/big.bin" "$TMP/local/big.bin"
log "cp download OK"
if timeout 20 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" cp "$TMP/local/big.bin" "$ADDR:upload.bin" > "$TMP/cp-up.log" 2>&1; then
  echo "cp upload unexpectedly succeeded on read-only server" >&2
  exit 1
fi
log "cp upload rejected on read-only server OK"

# 4b) serve files :rw + cp upload
kill "$SERVE_FILES_PID" 2>/dev/null || true
wait "$SERVE_FILES_PID" 2>/dev/null || true
printf 'uploaded through cli rw service\n' > "$TMP/local/upload.bin"
TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_B_INTERNAL" "$BIN" serve files "$TMP/root:rw" --derp-map "$MAP_URL" > "$TMP/serve-files-rw.log" 2>&1 &
SERVE_FILES_PID=$!
PIDS+=($SERVE_FILES_PID)
wait_for_pattern "$TMP/serve-files-rw.log" 'server address: tc' 80
ADDR="$(grep -o 'tc[A-Za-z0-9_-]*' "$TMP/serve-files-rw.log" | head -1)"
grep -q 'serving .* read-write' "$TMP/serve-files-rw.log"
timeout 25 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" cp "$TMP/local/upload.bin" "$ADDR:uploaded.bin" > "$TMP/cp-up-rw.log" 2>&1
cmp "$TMP/local/upload.bin" "$TMP/root/uploaded.bin"
log "serve files :rw + cp upload OK"

# 5) pipe send/recv over NAT
TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_B_INTERNAL" "$BIN" pipe recv --derp-map "$MAP_URL" > "$TMP/recv-stdout.bin" 2> "$TMP/pipe-recv.log" &
PIPE_RECV_PID=$!
PIDS+=($PIPE_RECV_PID)
wait_for_pattern "$TMP/pipe-recv.log" 'server address: tc' 80
PIPE_ADDR="$(grep -o 'tc[A-Za-z0-9_-]*' "$TMP/pipe-recv.log" | head -1)"
printf 'pipe-payload-through-nat\n' > "$TMP/pipe-input.txt"
timeout 25 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" pipe send "$PIPE_ADDR" < "$TMP/pipe-input.txt" > "$TMP/pipe-send.log" 2>&1
grep -q 'sent 25 bytes' "$TMP/pipe-send.log"
for _ in $(seq 1 50); do [ -s "$TMP/recv-stdout.bin" ] && break; sleep 0.1; done
cmp "$TMP/pipe-input.txt" "$TMP/recv-stdout.bin"
log "pipe send/recv over NAT OK"

# 6) negative control: drop inbound UDP on NAT A -> path must stay on DERP
stop_proxy_a
python3 "$PROXY" --internal-port "$NAT_A_INTERNAL" --public-port "$NAT_A_PUBLIC" --drop-inbound > "$TMP/proxy-a-drop.log" 2>&1 &
PROXY_A_PID=$!
PIDS+=($PROXY_A_PID)
sleep 0.2
timeout 25 env TAILPEER_NAT_GATEWAY="127.0.0.1:$NAT_A_INTERNAL" "$BIN" tool ping "$ADDR" --debug-path > "$TMP/ping-blocked.log" 2>&1 || true
grep -q '^ping:' "$TMP/ping-blocked.log"
grep -q 'path=derp ' "$TMP/ping-blocked.log"
log "negative control (inbound UDP blocked) stays on DERP OK: $(grep '^path=' "$TMP/ping-blocked.log")"

log "ALL CLI E2E CHECKS PASSED"
