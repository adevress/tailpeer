# Tailpeer Design Overview

> **Effio migration note:** the current implementation is built on the direct-style
> `dojio::effio` fiber API and the kiwaii effect-based HTTP/DNS/TLS API. Operations
> are ordinary functions called inside fibers (e.g. `Client::connect(Switch&)`,
> `client.ping()`, `TcpStream::read/write`, `Listener::accept_tcp`, `Server::start`);
> there are no callback or continuation APIs. Lifecycle fibers are forked into the
> `dojio::effio::Switch` passed to `Client::connect` / `Server::start`. Callback
> references and `RingEngine` snippets later in this historical design document are
> superseded by that API.


`libtailpeer` is a C++20, fully-asynchronous (dojio / `io_uring`, single-threaded
share-nothing) reimplementation of Tailscale's **tailcat**: a peer-to-peer
encrypted tunnel between exactly two parties. There are two roles:

- **Server** (`src/tailpeer/server.cpp`) — generates a node keypair + preshared
  key, fetches the public DERP map (or uses an injected region), selects a
  region (lowest STUN latency by default), **connects outbound** to that
  region's relay, and publishes a **`tc...` address** embedding the region.
  It never runs a DERP relay itself. The address *is* the capability: it
  bundles the server's public key, the PSK, and the DERP/STUN contact info.
- **Client** (`src/tailpeer/client.cpp`) — takes a `tc...` address, uses the
  embedded region (or fetches the map when only a RegionID is present),
  connects outbound to the same relay, authenticates, and opens encrypted TCP
  streams / UDP flows to the server.

Both peers are DERP **clients** of the public relay. The relay just forwards
`SendPacket`/`RecvPacket` frames between them; all tunnel payloads are framed
and encrypted end-to-end under the PSK, and the direct UDP path established by
STUN + Disco is the primary data plane.

## Layer stack (as implemented)

```
┌──────────────────────────────────────────────────────────────┐
│ Services / CLI:  send, recv, ls, cp, serve files  (services/) │
├──────────────────────────────────────────────────────────────┤
│ TunnelSession: stream/flow multiplexing, TunnelFrame codec    │
│   OpenTcp/OpenTcpForward/OpenUdp/OpenUdpForward/Data/Fin/    │
│   Reset/Datagram/CloseUdp   (tunnel.cpp, tunnel.hpp:28)       │
│   → each frame AEAD-encrypted with the PSK (ChaCha20-Poly1305)│
│   → sent through a PacketTransport (see below)               │
├──────────────────────────────────────────────────────────────┤
│ PacketTransport (tunnel.hpp): DerpTransport (DERP relay) or  │
│   MagicsockTransport (path selector below)                   │
├──────────────────────────────────────────────────────────────┤
│ Magicsock (magicsock.hpp/cpp) — DIRECT UDP PATH (primary):   │
│   one unconnected UDP socket per family (0.0.0.0:0, [::]:0)  │
│   permanent RecvFrom loops; STUN netcheck (RFC 5389); Disco  │
│   TS💬 Ping/Pong/CallMeMaybe hole punching; per-peer path    │
│   state machine NoPath→Probing→DirectActive→Degraded         │
│   (send rule: direct UDP when DirectActive+fresh, else DERP) │
├──────────────────────────────────────────────────────────────┤
│ DERP relay client (DerpRelayClient): outbound to the public  │
│   relay; TLS + HTTP `Upgrade: DERP`, then the DERP client    │
│   handshake (ServerKey/ClientInfo/ServerInfo). One connection│
│   per process, SendPacket(dest)/RecvPacket(source) demux.    │
│   "meow"/"meowed" registration + CallMeMaybe over it         │
├──────────────────────────────────────────────────────────────┤
│ TCP + TLS (kiwaii TLS session) + HTTP upgrade to the relay;  │
│   insecure_for_tests=true skips TLS/HTTP for local fixtures  │
└──────────────────────────────────────────────────────────────┘
```

**Direct-path-primary architecture** (instructions/udp-hole-punching.md): DERP is
only the bootstrap/control channel and the fallback relay. After the meow handshake
both sides exchange Disco `CallMeMaybe` over DERP with their UDP endpoints (local
interface addresses + STUN reflexive addresses), then punch holes with Disco
`Ping`/`Pong` datagrams over direct UDP; the first `Pong` promotes the peer path to
`DirectActive` and all tunnel data flows over direct UDP (heartbeats keep it alive,
silence demotes it to `Degraded` — where heartbeats keep probing so a transient
blip recovers — and only after a second timeout to `NoPath`, when the peer
re-advertises endpoints and punches again). A local mapping change (e.g. a
late STUN answer) restarts probing for `NoPath` peers so a staggered punch
does not stay stuck on DERP. Everything runs on the
`dojio::RingEngine`: UDP I/O is `dojio::send_to`/`dojio::recv_from`
(IORING_OP_SENDMSG/RECVMSG), timers are `dojio::Timer`, and packet buffers move by
value through the operations (recv buffers are recycled into the next `recv_from`,
sent buffers into a small free list), so the steady-state hot path does no heap
allocation.

Byte-exact codecs (unit-tested round-trips, used for wire interop): **STUN**
(`stun.cpp`), **Disco** `TS💬` (`disco.cpp`), **WireGuard Noise_IKpsk2**
(`wireguard.cpp`, codec-only for now — the live tunnel frames ride directly on the
magicsock path protected by the PSK AEAD layer), the **userspace netstack/filter**
(`filter.cpp`, MTU 1280, ULA `fd7a:115c:a1e0::/48`, NAT64 `64:ff9b::/96`).

## The `tc...` address — capability and identity

`Addr` = `"tc"` + unpadded base64url of a CBOR map `wireConnInfo` (`addr.cpp`,
spec in `instructions/03-wire-format-and-protocols.md` §2):

| key | field | meaning |
| --- | --- | --- |
| `p` | ServerPublic | server **NodePublic** (X25519) — the pinned identity |
| `k` | ServerDiscoPublic | server disco key (optional) |
| `q` | PresharedKey | 32B (or 16B if hybrid) — the symmetric secret |
| `y` | Hybrid | ML-KEM-768 flag |
| `r`/`i` | Region/RegionID | DERP map: nodes with host/IPv4/IPv6, STUN port, DERP port |

Each peer's tunnel IPv6 address is derived deterministically from its node key:
`fd7a:115c:a1e0::/48` + first 10 bytes of `NodePublic` (`tc_addr_for_key`,
`addr.cpp:556`). So **possession of the `tc...` string = authorization to
connect**; the server can additionally gate clients with
`Server::set_allow_client(NodePublic)` (`server.cpp:184`).

# State diagram of two peers communicating

## Message sequence (happy path)

```
CLIENT (C)                    PUBLIC DERP RELAY (R)                    SERVER (S)
  | parse tc-addr → ConnInfo{server_pub, psk, region}                 |
  | fetch DERP map only if the address carries a bare RegionID       | fetch map (Tailcat-Mode: server),
  |                                                                   | STUN-probe regions, pick lowest RTT
  |── TCP+TLS /derp Upgrade: DERP ──►|◄── TCP+TLS /derp Upgrade: DERP ──|
  |◄─ ServerKey / ClientInfo / ServerInfo ─►|◄─ ServerKey / ClientInfo / ServerInfo ─►|
  |== DERP relay session READY (client role) ==                       |
  |── SendPacket(dest=S, meow ping) ─────────►|── RecvPacket(src=C) ──►| register C, add magicsock peer
  |◄─ RecvPacket(src=S, "meowed") ────────────|◄─ SendPacket(dest=C) ──| (meow retransmit every 1s until acked)
  |◄─ RecvPacket(src=S, CallMeMaybe) ─────────|◄─ SendPacket(dest=C) ──| S advertises its UDP endpoints
  |── SendPacket(dest=S, CallMeMaybe) ───────►|── RecvPacket(src=C) ──►| C advertises its UDP endpoints
  |── UDP Disco Ping ────────────────────────────────────────────────►|→ Pong ──► DirectActive both sides
  |== TunnelSession established, data on DIRECT UDP ==                 |
  |── AEAD_psk(OpenTcp/Data/Fin) over DIRECT UDP ───────────────────►|→ listener/on_tcp → TunnelStream
  |◄─ AEAD_psk(Data) over DIRECT UDP ────────────────────────────────|  (if the direct path degrades,
  |   the same frames fall back to SendPacket/RecvPacket over DERP)   |
```

## Client state machine (`client.cpp` ClientImpl)

```
Idle ──create()──► Ready(addr parsed, keys set)
  │ ensure_connected()
  ▼
Connecting ──DerpRelayClient::connect──► relay READY ──► send MeowPing (retransmit 1s)
  │                                     │ on "meowed" → Connected (waiters flushed,
  │                                     │ ping() callback with latency, CallMeMaybe sent)
  │ relay error / close ────────────────┴──► waiters failed; backoff reconnect (1,2,4,8,16,32s)
  ▼
Connected: ping / dial_tcp_port / dial_tcp / dial_udp_port / dial_udp / drain_tcp
  │
  ▼ close()
Closed (all waiters + streams fail with ErrorOpcode::Closed)
```

## DERP relay client FSM (`src/tailpeer/relay.cpp` DerpRelayClient)

```
Idle ──resolve host──► Connecting ──TCP──► TlsHandshake ──TLS──► HttpUpgrade
     ──GET /derp, Upgrade: DERP, 101──► DerpHandshake
     ──ServerKey → ClientInfo → ServerInfo──► READY
READY:   client Ping every 30s → server Pong (a second tick without a reply,
         or a half-open socket, closes the relay); SendPacket(dest) on demand;
         RecvPacket(source) dispatched to the peer keyed by source;
         PeerGone(key, reason): reason 1 (`NotHere`, relay has no path yet) is
         ignored, reason 0 (`Disconnected`) drops the peer only when its direct
         UDP path is not active; any parse failure / EOF → close()
```

The in-tree `DerpServer`/`DerpConnection` are now only a loopback test fixture:
they route `SendPacket` by destination node key like a real relay, and are
never started by `Server`.

## TunnelSession + stream FSM (`tunnel.cpp`)

Per peer-pair one `TunnelSession`, keyed server-side by client `NodePublic`
(`sessions_` map). Frames have a 9-byte header: `type:u8, id:u32be, len:u32be`.

```
TCP stream (TunnelStream), per id:
  OpenTcp/OpenTcpForward ──► OPEN ──Data──► OPEN ──Fin──► EOF (reads return empty)
                                        └─Reset (either side)──► CLOSED (pending reads fail ConnectionReset)
UDP flow (TunnelUdpFlow), per id:
  OpenUdp/OpenUdpForward ──► OPEN ──Datagram──► OPEN ──CloseUdp──► CLOSED
Session close → all streams/flows on_reset(); DERP conn closed.
```

Server-side admission: `OpenTcp` to a port with a registered `Listener` →
`listener->deliver_tcp`; else the `on_tcp` handler; else `Reset`
(`tunnel.cpp` `handle_payload`). This is the `served_tcp_ports` filter role
from the spec (`filter.cpp`).

# Security of the connection

Key hierarchy — distinct X25519 keypairs plus a symmetric PSK (`key.cpp`):

1. **Node key** (`NodePrivate`/`NodePublic`): the long-term identity. The
   server's is pinned in the `tc...` address; the client proves possession of
   its own via the DERP `ClientInfo` box.
2. **Disco key**: derived, not independent —
   `DiscoPrivate = clamp(HMAC-SHA256(node_priv, "github.com/tailscale/tailcat disco key v1"))`
   (`disco_private_for_node`, `key.cpp:118`). This is deliberate
   **unlinkability** (fix for upstream issue `cb1e0d753`): disco packets expose
   `DiscoPublic` in cleartext on direct UDP paths, and because it is derived
   from the node key you cannot recover the node key from it.
3. **PSK**: random 32 bytes generated by the server (`PresharedKey::generate`),
   embedded in the address, optionally truncated to 16 bytes for the
   hybrid-PQ mode (`for_hybrid()`).

Where each is used:

- **Transport / bootstrap (DERP)** — production spec: TLS (memory-BIO,
  non-blocking, cert verified against `cert_name`/`host_name`;
  `insecure_for_tests` only for the loopback demo, where `DerpServer` binds
  `127.0.0.1` plaintext, `tunnel.cpp:1015`). On top of that, the DERP
  handshake itself is authenticated with NaCl `crypto_box` (X25519 +
  XSalsa20-Poly1305): `FrameClientInfo` = client NodePublic (clear) + 24B nonce
  + box(JSON) sealed from client private to server public
  (`derp_frame.cpp:110`); the server opens it with the advertised client
  public + its own private. The client seals `FrameClientInfo` to the relay's
  `FrameServerKey` (`relay.cpp` `on_frame`); since the DERP map carries no
  out-of-band relay key, the relay is trusted only to forward frames, never to
  see or vouch for the tunnel payload.
- **Tunnel payload (the actual security boundary vs. the relay)** — every
  `TunnelFrame` is AEAD-encrypted with ChaCha20-Poly1305 under the PSK before
  being wrapped in a DERP packet (`TunnelSession::send_wire` /
  `handle_payload`, `tunnel.cpp:565,646`). Each frame carries a per-session
  64-bit epoch plus a per-direction 64-bit counter in the clear; that 16-byte
  header is bound as AEAD associated data (so no bit of it can be tampered
  with) and the nonce is the low 32 bits of the epoch followed by the counter
  (`make_nonce`). A recreated session therefore never reuses an AEAD nonce under
  the same static PSK, and the receiver resets its replay window only after a
  frame bearing the new epoch has been authenticated. Decryption
  failure → frame silently dropped. Even though the DERP server terminates TCP,
  it only sees ciphertext; metadata (which node keys talk, sizes, timing) is
  visible to it. With a zero PSK (`--psk=false` equivalent) this inner layer is
  skipped (`if (!psk_.is_zero())`).
- **Disco / NAT hole-punching (codec)** — envelope
  `"TS💬" + sender DiscoPublic + 24B nonce + crypto_box(...)` where the box key
  is `HSalsa20(0, X25519(my_disco_priv, peer_disco_pub))` (`disco.cpp`
  `encode_envelope`). Messages: Ping (txid + sender NodePublic), Pong (txid +
  observed source addr), CallMeMaybe (list of 18-byte endpoints). A Pong over
  direct UDP promotes the peer from DERP to a direct path — the only place the
  disco key appears on the wire, which is why it must not equal the node key.
- **WireGuard layer (codec, `wireguard.cpp`)** — full
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`: 148B initiation / 92B response /
  64B cookie reply / type-4 transport (`receiver_index + 64-bit counter +
  ChaCha20Poly1305(packet)`); `mac1 = BLAKE2s(hash("mac1----" ‖ peer_static))`
  anti-DoS; TAI64N timestamps for replay ordering; optional hybrid ML-KEM-768
  with the 16-byte truncated PSK. Cryptokey routing maps each peer to
  `fd7a:115c:a1e0::<first 10B of node pub>/128`, NAT64 `64:ff9b::/96` for IPv4.
- **Meow hardening** (`meow.cpp`): zero disco key rejected (remote-DoS fix
  `79da910c4`), trailing bytes ignored, magic + type checked. Address parsing
  rejects CBOR `null` elements, validates PSK length (16 vs 32), and rejects
  malformed `tc...` **before** any DNS lookup so a mistyped address never
  leaks to a resolver (fix `5cb1ec356`). Key comparisons are constant-time
  (`sodium_memcmp`).

## Threat-model caveats

The security model of tailpeer is directly inherited from the security model of `tailcat` from tailscale. Check it if you want to learn more

## Scope note

The direct-UDP magicsock path is live: after the Meow handshake and a Disco
Ping/Pong exchange, `TunnelSession` frames ride direct UDP and fall back to the
DERP relay only when the path degrades. The relay sees PSK-AEAD ciphertext in
both cases. The full WireGuard Noise_IKpsk2 engine is still codec-only
(`src/tests/test_wire.cpp`); tailpeer keeps the PSK AEAD envelope on top of the
path selector. STUN, Disco, DERP frames and the address codec are byte-exact
with the Go tailcat / Tailscale stack. The DERP-over-WebSocket fallback is not
implemented; relays must accept `Upgrade: DERP`.
