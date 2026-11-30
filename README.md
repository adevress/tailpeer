# tailpeer

`libtailpeer` is a C++20, asynchronous reimplementation of the Tailcat peer-to-peer
tunnel on top of [dojio](https://github.com/radiostreams/dojio) (`io_uring`).

The library provides:

- Byte-exact Tailcat address (CBOR + base64url) and key primitives.
- Meow discovery, DERP relay framing, STUN, and Disco wire codecs.
- A userspace tunnel with encrypted frames, TCP streams, UDP flows, and listeners.
- An async `Server` / `Client` API and the `tailpeer` CLI (`send`, `recv`, `ls`, `cp`, `serve files`).
  `tailpeer serve files <dir>` serves a directory read-only; `tailpeer ls <tc-addr>[:path]` and
  `tailpeer cp <source> <target>` use scp-style `<tc-addr>[:path]` remote arguments.
- A hermetic loopback DERP/tunnel demo and unit tests.

## Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

If libsodium/OpenSSL are installed in a non-standard prefix, set `PKG_CONFIG_PATH`
before configuring. The demo can be run with:

```sh
./build/src/demo_loopback_derp_tunnel
```

## Layout

- `include/tailpeer/` — public headers.
- `src/tailpeer/` — implementation and internal headers.
- `src/tests/` — doctest unit tests.
- `src/benches/` — nanobench benchmarks.
- `src/demos/` — CLI and loopback demo.
- `instructions/` — architecture and protocol specifications.
