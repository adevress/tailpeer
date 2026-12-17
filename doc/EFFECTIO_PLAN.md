# Tailpeer on effio / fibers — migration plan

Goal: remove every callback/continuation-based API from tailpeer and rebuild the
same feature set (tc address, DERP fetch/relay/TLS/HTTP upgrade, Meow handshake,
DERP fallback, STUN/disco hole punching, reliable multiplexed TCP/UDP tunnel,
file service, send/recv pipe service, diagnostics, CLI) on `dojio::effio` and
`kiwaii` effect APIs. Fibers use ordinary sequential code; structured
concurrency is provided by `dojio::effio::Switch`.

## Phases

1. **Dependencies & build** — pin dojio main (`effio`) and kiwaii
   `kiwaii-effect-api` through Nix, keep CMake/pkg-config resolution, verify
   dependency build.
2. **Core direct-style primitives** — `FiberEvent`/`FiberChannel` internal
   helpers, direct DNS (`host_resolve`), direct DERP map fetch
   (`derp_fetch`), direct region selection (`region_select`), direct DERP relay
   client (TLS/HTTP upgrade/framing using fibers), STUN responder, test relay.
3. **Magicsock** — direct-style path manager with fiber receive/timer loops,
   direct UDP send/recv, STUN/Disco/hole punching, path states and stats.
4. **Tunnel session & streams** — direct-style reliable TunnelSession,
   `TcpStream`/`UdpFlow`/`Listener` read/write/accept returning values, replay
   protection, retransmission tick loop, flow control.
5. **Client & Server** — `Client::connect(Switch&, options)` and
   `Server::start(Switch&, options)` doing sync setup then forking lifecycle
   fibers; direct `ping`, `disco_ping`, `dial_tcp*`, `dial_udp*`, `drain_tcp`,
   `listen_tcp/udp`, `accept`.
6. **Services, demos, CLI** — direct SFTP file service (`attach_file_service`,
   `list_files`, `copy_files`), direct `send_stream`/`recv_stream`, rewrite
   demos/CLI; preserve commands `parse`, `tool ping|stun`, `serve [files]`,
   `ls`, `cp`, `pipe send|recv`.
7. **Tests & format** — port unit/e2e tests to fibers, run `ctest -V`, run
   sanitizers, run `task format`.

Each phase is reviewed with `~/instructions/basic-review.md`. After all phases:
emulated NAT e2e, an oracle simplification pass, then an oracle security review.


## Status

All phases are completed: dependencies pinned to dojio main (`40e21a0`) and kiwaii
`kiwaii-effect-api` (`67ed87e`); callbacks/continuations removed from the public API;
direct-style relay, DERP fetch, region selection, Magicsock, reliable tunnel streams,
Client/Server, file/pipe services and CLI implemented on `dojio::effio::Switch`
fibers. 51 unit/e2e tests, ASan/UBSan runs and `scripts/cli_e2e.sh` (including an
emulated stateful-NAT UDP environment and a drop-inbound negative control) pass.
