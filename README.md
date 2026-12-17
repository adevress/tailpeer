# tailpeer

[![build](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=build%20%2B%20tests&label=build)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)
[![format](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=nix-format%20check&label=format)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)
[![asan](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=address%20sanitizer%20build%20%2B%20tests&label=asan)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)
[![ubsan](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=undefined%20sanitizer%20build%20%2B%20tests&label=ubsan)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)

`libtailpeer` is a C++20, direct-style asynchronous reimplementation of the Tailcat
peer-to-peer tunnel on top of [dojio](https://github.com/radiostreams/dojio) (`io_uring`,
`dojio::effio` fibers) and [kiwaii](https://github.com/adevress/kiwaii) (effio HTTP/DNS/TLS).

Like tailcat, tailpeer allows to setup a direct connection between two hosts (even if these hosts are behind firewall)

- Tailpeer does that by miming the (amazing!) protocol of tailscale and miming the tailcat architecture
- Tailpeer prefers UDP hole punching and uses DERP only as the bootstrap/control channel and last-resort relay
- Tailpeer uses the *same public DERP map as Tailcat* (`https://tailcat.dev/derpmap.json`): it extracts the relay and STUN endpoints from that map, and both peers connect outbound to the selected relay. No local DERP server is started. A self-hosted map/relay can be selected with `--derp-map` or an explicit region.


Operations supported
- serve/copy/list files
- forward ports
- data pipes

## What is the difference with tailcat ?

Tailcat is a go binary
Tailpeer is a C++ library that can also be integrated within an application for P2P communication.


## Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Good behavior

This software uses the free and public infrastructure provided by Tailscale.
- Please act consienciously, do not overload nor spam Tailscale infrastructure
- Keep this software only for a fair usage and for a usage in accordance with the law
- Please take a Tailscale subscription if you can (e.g VPN) as a give back. They do provide awesone products !).

Concretely, the client keeps its footprint low: the DERP/STUN map is cached for
an hour (revalidated with `If-None-Match`), STUN probing backs off exponentially
(up to 16x) while the network blocks UDP, relay traffic is capped at 4 MiB in
flight, and a relay that stops answering the 30 s Ping/Pong watchdog is dropped
instead of being polled forever.


## Layout

- `include/tailpeer/` — public headers.
- `src/tailpeer/` — implementation and internal headers.
- `src/tests/` — doctest unit tests.
- `src/benches/` — nanobench benchmarks.
- `src/demos/` — CLI and loopback demo.
- `instructions/` — architecture and protocol specifications.
