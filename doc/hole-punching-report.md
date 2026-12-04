> **Design update (current tree):** this report describes the earlier local-relay
> design. `Server` no longer starts a DERP/STUN endpoint. Both peers now use the
> public DERP map (`https://tailcat.dev/derpmap.json`), connect outbound to the
> selected relay over TLS + HTTP `Upgrade: DERP`, and take STUN servers from the
> same region. `DerpServer`/`StunServer` remain only as explicit loopback test
> fixtures. The reliability and MTU fixes below are still in force.

# Report — file serving through hole punching ("Connection refused")

Status: fixed and demonstrated between the two machines
(`adrien-work1` ↔ `spark-8608`, `fd7a:115c:a1e0::3a3a:105a`).
Upstream reference: `github.com/tailscale/tailcat` (checked out in
`base/tailcat`) and `github.com/tailscale/tailscale`
(`wgengine/magicsock`, `wgengine/netstack`).

## 1. Symptom

```console
$ tailpeer serve files /tmp/tpdemo          # on spark-8608
server address: tcpGFwWCCXWbPf…

$ tailpeer ls tc…:                          # on adrien-work1
connect: Connection refused
```

The tunnel never came up. Nothing about hole punching, NAT or the file service
was even reached: the very first TCP connection (to the DERP control channel)
failed.

## 2. Root causes

### 2.1 The server advertised (and bound) the DERP relay on loopback

`tail peer serve files` hard-coded `advertise_host = "127.0.0.1"`, and
`DerpServer::start` bound `INADDR_LOOPBACK` unconditionally. The tailcat address
it printed therefore embedded `HostName: 127.0.0.1, DERPPort: NNNNN`. A client on
another machine connects to *its own* `127.0.0.1:NNNNN` → `ECONNREFUSED`.

Upstream parity: tailcat's address carries the DERP map node the server is
reachable at, and a DERP node listens on a routable interface. Loopback is only
valid for same-host tests (`InsecureForTests`/loopback demos).

### 2.2 No STUN responder advertised, no reflexive endpoint discovery

Upstream DERP nodes serve STUN on the same node (`tailcfg.DERPNode.STUNPort`), and
magicsock uses it to learn the *externally mapped* UDP endpoint. In this build
`serve files` never started a STUN responder, so the address advertised
`STUNPort: 0`; clients probed `host:3478` (nothing there). Peers only exchanged
their local interface addresses, which is not enough behind NAT.

### 2.3 Data-plane divergence from upstream (the deeper bug)

Upstream tailcat (see `base/tailcat`):

* `tailcat.go` — `MaxUDPPayload = 1232` (1280-byte tunnel MTU minus IPv6/UDP
  headers); the data path carries **WireGuard transport messages**, one per
  datagram, whose size is bounded by the IP MTU.
* `base/tailcat/tailcat.go` (`newNetstack`, around line 2015) — TCP is terminated
  by **gVisor's userspace netstack** (`tailscale.com/wgengine/netstack`), and the
  file service is SSH/SFTP over that TCP (`tailcat_ssh.go`, `tailcat_files.go`).
  Reliability, ordering, retransmission, congestion and flow control come from
  TCP.
* `tailscale/wgengine/magicsock/magicsock.go` — `socketBufferSize = 7 << 20`
  socket buffers, and `endpoint.go:addrForSendLocked/send` select the trusted
  direct UDP endpoint, falling back to DERP; there is **no** reliability or
  fragmentation in magicsock itself, only MTU-sized WireGuard packets.
* WireGuard transport messages carry an **explicit 8-byte counter** in the clear
  (16-byte header: type + receiver index + counter), so loss/reordering cannot
  desynchronise the AEAD nonce.

This C++ implementation instead shipped app-level "tunnel frames" (OpenTcp/Data/
Fin, up to 64 KiB) directly over magicsock, with:

* an implicit AEAD counter (fine over TCP/DERP, broken over lossy UDP: the first
  lost datagram desynchronises every following packet),
* 64 KiB payloads per UDP datagram (`EMSGSIZE` beyond 65507 bytes; IP
  fragmentation below that, routinely dropped by firewalls/NAT),
* no retransmission/flow control (the "netstack" is documented as "represented by
  the reliable tunnel transport", but that transport was not reliable over UDP),
* a path chosen when a frame is queued: a file server that wrote a whole file in
  one burst committed all of it to the DERP relay before the hole punch finished.

Observed with `--verbose` before the fix: 322 data frames were handed to the
transport in ~4 ms, all tagged `state=NoPath` (DERP), and the punch completed only
afterwards. When the punch did complete first, the 20 MiB transfer stalled at
~107 KiB because the datagrams exceeded the UDP limit and the AEAD counter
desynchronised.

## 3. Upstream-faithful fixes

| Area | Upstream behaviour | Change in this tree |
| --- | --- | --- |
| DERP reachability | address carries the reachable node | `ServerOptions::advertise_host` auto-detects a non-loopback IPv4; `derp_bind_host` binds all interfaces (`src/tailpeer/server.cpp`, `include/tailpeer/server.hpp`); `DerpServer::start` takes the bind address |
| STUN | DERP node serves STUN, advertised in the map | `ServerOptions::enable_stun` (on by default in `serve files`), ephemeral port advertised in the address; the server also STUNs its own responder to learn its mapped endpoint |
| Payload size | `MaxUDPPayload = 1232` | `k_max_udp_datagram = k_max_udp_payload` (1232) and stream payload `k_stream_mss`; stream writes are split into MTU-sized frames (`src/tailpeer/tunnel.cpp`) |
| UDP socket buffers | 7 MiB | `grow_udp_socket_buffers` on both magicsock sockets |
| AEAD nonce | counter in the clear (WireGuard) | 8-byte counter prepended to every encrypted tunnel frame + 64-packet replay window (`TunnelSession::send_wire`/`handle_payload`) — loss/reordering safe |
| Reliability | TCP in the netstack | the tunnel stream transport now implements what TCP provided: byte sequence numbers (`DataSeq`), cumulative ACKs (`Ack`), receive-window flow control, producer backpressure, RTO with per-segment deadlines and backoff, duplicate-ACK fast retransmit, congestion window (10×MSS start, 64 KiB ssthresh), FIN as a sequenced, retransmitted frame (`FinSeq`) |
| Diagnostics | — | `--verbose` (`TAILPEER_VERBOSE=1`) traces every phase on both sides: address/DERP/STUN, Meow handshake, CallMeMaybe, probing, pongs, path promotion/roaming/demotion, retransmissions and file queries; timestamps are relative to process start |
| Errors | — | connect failures name the relay, the endpoint, the errno and, for loopback relays, the exact fix (see §5) |

Wire change note: the tunnel frame protocol is internal (the tailcat-byte-exact
codecs — address/CBOR, STUN, Disco, DERP frames, WireGuard Noise — are untouched).
The new `DataSeq`/`Ack`/`FinSeq` frames and the per-session `epoch:u64` +
`counter:u64` AEAD header are covered by the new regression tests
`reliable tunnel stream survives packet loss` and `a recreated tunnel session
resynchronises the peer replay window` (`src/tests/test_tunnel.cpp`); the latter
transfers 512 KiB over an in-memory link that drops every 5th/7th data packet and
verifies the bytes, and pins that a recreated session is accepted.

## 4. Regression coverage

Every fix is locked by a test. Each was mutation-checked (bug reintroduced →
test fails), except the AEAD-counter one, which failed against the real lossy
link before the fix.

| Fixed problem | Test (all in `src/tests/`) |
| --- | --- |
| `serve files` advertised loopback instead of a reachable host | `test_hole_punching.cpp: server advertises a reachable DERP relay by default` |
| DERP relay bound to `127.0.0.1` only (the reported `ECONNREFUSED`) | `advertised DERP relay is reachable on its advertised address` (TCP connect + full Client bootstrap through the non-loopback address) |
| No STUN responder advertised / not answering | `server advertises a working STUN responder when enabled` (real UDP binding request → XOR-MAPPED-ADDRESS round-trip) |
| STUN advertised when disabled | `server does not advertise STUN when it is disabled` |
| Invalid `derp_bind_host` silently accepted | `invalid DERP bind host is rejected` |
| "Connection refused" without context | `connection failure explains a loopback DERP relay` (relay, errno 111, loopback cause, `--advertise-host` hint) |
| `--verbose` plumbing | `diagnostics honour the configured level` |
| UDP datagram > tunnel MTU (incl. the 8-byte `DataSeq` field) | `test_tunnel.cpp: tunnel frames fit the tunnel MTU` (every captured packet ≤ 1232 bytes) |
| Implicit AEAD counter desynchronising on loss/reordering | `reliable tunnel stream survives reordering and duplicates` |
| No retransmission/flow control on the direct path | `reliable tunnel stream survives packet loss` (512 KiB with 20 % loss, verified byte-for-byte) |
| DERP `PeerGone(NotHere)` during bootstrap failed the caller's pending dial | `a relay PeerGone NotHere during bootstrap keeps a queued dial pending` |
| A recreated `TunnelSession` deadlocked the peer's AEAD replay window | `a recreated tunnel session resynchronises the peer replay window` |
| Forged/unauthenticated epoch could reset replay protection and replay captured packets | `a forged tunnel epoch cannot reset replay protection` (AEAD binds the clear `epoch||counter` header) |
| Half-open DERP TCP connection stayed "ready" for ~15 min | 30 s Ping/Pong watchdog + `SO_KEEPALIVE` in `DerpRelayClient` |
| Blackholed relay stalled server startup on the ~127 s SYN timeout | per-attempt 10 s relay connect timeout in `ServerImpl::try_next_relay` |
| Untrusted DERP map number could throw (`std::stod`) | `a malformed DERP map number is rejected without throwing` |
| Parser reallocated on every chunk (quadratic) / grew unbounded | `DERP frame parser compacts a large partially-received frame`, `DERP frame parser rejects an oversized frame` |
| `Degraded` path sent no heartbeats for the whole timeout | `a Degraded direct path keeps sending heartbeats` |

`ctest`: 6/6 on both `adrien-work1` (x86-64) and `spark-8608` (aarch64); 46 unit
test cases total, the hole-punching ones pass on both.

## 5. Evidence

Both machines build and pass `ctest` (6/6).

```
# local -> remote, 20 MiB
$ tailpeer cp tc…:big.bin /tmp/copy-big.bin --verbose
[   0.026s] files: client requesting GET "big.bin" -> "/tmp/copy-big.bin"
[   0.073s] magicsock: hole punched …: DirectActive via [fd7a:…:3a3a:105a]:50437
[   0.077s] magicsock: tunnel data now flowing over the direct UDP path …
copied 20971520 bytes                                   (5.8 s, ~3.6 MiB/s)
sha256 ba0b3f97…6bc83b  (matches the source)

# server side of the same transfer
[9.707s] server: MeowPing from client … registering for hole punching
[9.714s] files: server sending "/tmp/tpdemo/big.bin" (20971520 bytes)
[9.753s] magicsock: hole punched …: DirectActive via 100.109.60.104:35265
[9.757s] magicsock: tunnel data now flowing over the direct UDP path …

# path summary
$ tailpeer ping tc…: --debug-path
path=direct-udp endpoint=[fd7a:…:3a3a:105a]:50437 state=DirectActive …
```

The 512 KiB lossy-link test recovers with fast retransmit and completes in a few
seconds while dropping 20 % of the data packets.

## 6. Improved error message

Against a server that still advertises loopback (the pre-fix binary):

```console
$ tailpeer ls tc…:
[tap warn] client: the tailcat address advertises loopback DERP relay 127.0.0.1:41045; it is only reachable from the server host itself
cannot reach the DERP relay advertised by this tailcat address: connect DERP relay to
127.0.0.1:41045 failed: Connection refused (errno 111). 127.0.0.1:41045 is a loopback
address, so only the server host itself can connect to it and the tunnel can never
bootstrap from another machine. Fix: restart the server advertising a reachable
address, e.g. `tailpeer serve files <directory> --advertise-host <reachable-ip>`
(the server binds the relay on all interfaces by default).
```

Non-loopback failures additionally report the errno and the endpoint that was
tried.

## 7. Environment note found while diagnosing

On this network the university uplink drops unsolicited inbound UDP on both hosts
(`tailpeer stun` responders are unreachable from the peer, while TCP to the same
address works, and `spark-8608` cannot even ping `adrien-work1`). Consequently
`stun_responses=0` and the direct path that gets promoted is the one over the
existing overlay addresses (`100.x`/`fd7a:…`), not the public IPv4 tuple. The
punching logic itself is correct: both sides send Disco Pings to every advertised
candidate, the first Pong promotes the path, and heartbeats keep it alive.

## 8. Remaining upstream gaps (documented, not regressions)

* `OpenTcp`/`OpenUdp` (stream setup) are sent once; upstream's TCP retransmits SYN.
  A lost setup datagram makes that one query wait for its timeout. Data, FIN and
  ACKs are retransmitted.
* No full userspace TCP/IP stack (gVisor) and no GSO/coalescing: throughput is
  bounded by per-packet AEAD + one io_uring round-trip per datagram (~3.6 MiB/s
  here vs ~8 MiB/s for `ssh` over the same link).
* DERP region selection/pickregion, WireGuard transport (this build keeps the
  PSK AEAD envelope) and peer-relay endpoints from recent magicsock are out of
  scope of this fix.
