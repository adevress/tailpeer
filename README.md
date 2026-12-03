# tailpeer

`libtailpeer` is a C++20, asynchronous reimplementation of the Tailcat peer-to-peer
tunnel on top of [dojio](https://github.com/radiostreams/dojio) (`io_uring`).

Like tailcat, tailpeer allows to setup a direct connection between two hosts (even if these hosts are behind firewall)

- Tailpeer does that by miming the (amazing!) protocol of tailscale and miming the tailcat architecture
- Tailpeer will prefer to uses UDP hole bunching by default and DERP as a last resort
- Tailpeer uses the same DERP server than Tailcat but allow to setup your own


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


## Layout

- `include/tailpeer/` — public headers.
- `src/tailpeer/` — implementation and internal headers.
- `src/tests/` — doctest unit tests.
- `src/benches/` — nanobench benchmarks.
- `src/demos/` — CLI and loopback demo.
- `instructions/` — architecture and protocol specifications.
