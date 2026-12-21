# Tailpeer
[![build](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=build%20%2B%20tests&label=build)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)
[![format](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=nix-format%20check&label=format)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)
[![asan](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=address%20sanitizer%20build%20%2B%20tests&label=asan)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)
[![ubsan](https://img.shields.io/github/check-runs/adevress/tailpeer/master?nameFilter=undefined%20sanitizer%20build%20%2B%20tests&label=ubsan)](https://github.com/adevress/tailpeer/actions/workflows/ci.yml)

`libtailpeer` is a C++20, direct-style asynchronous reimplementation of the Tailcat
peer-to-peer tunnel on top of [dojio](https://github.com/radiostreams/dojio) (`io_uring`,
`dojio::effio` fibers) and [kiwaii](https://github.com/adevress/kiwaii) (effio HTTP/DNS/TLS).


Tailpeer is a reimplementation of [Tailcat](https://github.com/tailscale/tailcat) in C++. You can see tailcat and tailpeer as a way to do netcat over the tailscale infrastructure.

Tailpeer can help you to open a safe, encrypted and reliable tunnel between two computers even if they are behind different firewalls. Tailpeer leverages Tailscale UDP hole punching mechanism and public DERP servers.

Tailpeer differs from tailcat by the following properties:
- It is a library first and give you an API `libtailpeer` to use it directly into your application
- It is C++ based and can be easily embedded in any language.
- It is single-threaded and I/O uring based for performance.

Like Tailcat, Tailpeer does not requires any admnistration priviledges to be used nor tailscale acount.


## Usage

Serve, copy and list files
```bash
# Serve files from a directory
tailpeer serve files /tmp/mydirectory
# serving /tmp/mydirectory read-only
# server address: tcpGFwWCBwg_kYJCiMxj6MEferYwtKq4OSjAO-lzUh-CDhvAuaEWFrWCDiqx-8qlAV22__agytTjXmTi-CP7-sRxOU3v9wcYn_L2FxWCDNIsTlHKyb5ZWu8UFGYFn# jeFt2RuaM2tFF9SFIQkAcyGFygaFhToGjYWhudGMzMDRhLmlwbi5kZXZhNG0xNzIuMjM4LjcuMTI0YTZ4HjI2MDA6M2MxODo6MjAwMDozMWZmOmZlMjk6ZThlOA

# List remote files
tailpeer ls tcpGFwWCBwg_kYJCiMxj6MEferYwtKq4OSjAO-lzUh-CDhvAuaEWFrWCDiqx-8qlAV22__agytTjXmTi-CP7-sRxOU3v9wcYn_L2FxWCDNIsTlHKyb5ZWu8UFGYFnjeFt2RuaM2tFF9SFIQkAcyGFygaFhToGjYWhudGMzMDRhLmlwbi5kZXZhNG0xNzIuMjM4LjcuMTI0YTZ4HjI2MDA6M2MxODo6MjAwMDozMWZmOmZlMjk6ZThlOA

# Copy a file fron remote
tailpeer cp tcpGFwWCBwg_kYJCiMxj6MEferYwtKq4OSjAO-lzUh-CDhvAuaEWFrWCDiqx-8qlAV22__agytTjXmTi-CP7-sRxOU3v9wcYn_L2FxWCDNIsTlHKyb5ZWu8UFGYFnjeFt2RuaM2tFF9SFIQkAcyGFygaFhToGjYWhudGMzMDRhLmlwbi5kZXZhNG0xNzIuMjM4LjcuMTI0YTZ4HjI2MDA6M2MxODo6MjAwMDozMWZmOmZlMjk6ZThlOA:my_file.txt ~/my_file.txt
# ls ~/my_file.txt

```


netcat send / recv

```bash
#  
tailpeer recv
# server address: tcpGFwWCCPkYqoYXeEWNawP0Pk4Kse6HcRxhCpDn3O7wSJJUtdY2FrWCC4OgqW6bgboPnzdtKFu8M2PXOzz-wrdVzuk0OFUpgsA2FxWCBYC1yGFj6-kMc1sVpMT4i7g62e6TWFtzv3twNIk2pq4mFygaFhToGjYWhudGMzMDJhLmlwbi5kZXZhNG0yMDguMTExLjM5LjM4YTZzMjYwNzpmNzQwOjA6M2Y6OjcyMA

# forward local traffic to port 1044 to remote port 22
echo "hello" | tailpeer send  tcpGFwWCCPkYqoYXeEWNawP0Pk4Kse6HcRxhCpDn3O7wSJJUtdY2FrWCC4OgqW6bgboPnzdtKFu8M2PXOzz-wrdVzuk0OFUpgsA2FxWCBYC1yGFj6-kMc1sVpMT4i7g62e6TWFtzv3twNIk2pq4mFygaFhToGjYWhudGMzMDJhLmlwbi5kZXZhNG0yMDguMTExLjM5LjM4YTZzMjYwNzpmNzQwOjA6M2Y6OjcyMA

# on remote: hello

```


Forward a port

```bash
# 
tailpeer serve port 22
# bind to port 22
# server address: tcpGFwWCBwg_kYJCiMxj6MEferYwtKq4OSjAO-lzUh-CDhvAuaEWFrWCDiqx-8qlAV22__agytTjXmTi-CP7-sRxOU3v9wcYn_L2FxWCDNIsTlHKyb5ZWu8UFGYFnjeFt2RuaM2tFF9SFIQkAcyGFygaFhToGjYWhudGMzMDRhLmlwbi5kZXZhNG0xNzIuMjM4LjcuMTI0YTZ4HjI2MDA6M2MxODo6MjAwMDozMWZmOmZlMjk6ZThlOA

# forward local traffic to port 1044 to remote port 22
tailpeer forward  tcpGFwWCBwg_kYJCiMxj6MEferYwtKq4OSjAO-lzUh-CDhvAuaEWFrWCDiqx-8qlAV22__agytTjXmTi-CP7-sRxOU3v9wcYn_L2FxWCDNIsTlHKyb5ZWu8UFGYFnjeFt2RuaM2tFF9SFIQkAcyGFygaFhToGjYWhudGMzMDRhLmlwbi5kZXZhNG0xNzIuMjM4LjcuMTI0YTZ4HjI2MDA6M2MxODo6MjAwMDozMWZmOmZlMjk6ZThlOA --port 1044

```


## Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Run with Nix

``` 
# checkout this repo and cd inside
nix run .#tailpeer -- --help


```


## Dependencies

- Dojio Async I/O system [dojio](https://github.com/radiostreams/dojio) 
- Kiwaii async HTTP client server library [https://github.com/adevress/kiwaii](https://github.com/adevress/kiwaii)
- OpenSSL and libsodium for cryptography primitives.

## Good behavior

This software uses the free and public infrastructure provided by Tailscale.
- Please act consienciously: Do not spam the free and open Tailscale infrastructure
- Use this software only with respect of the law
- Please take a Tailscale subscription if you can (They do provide awesone products !).



## Layout

- `include/tailpeer/` — public headers.
- `src/tailpeer/` — implementation and internal headers.
- `src/tests/` — doctest unit tests.
- `src/benches/` — nanobench benchmarks.
- `src/demos/` — CLI and loopback demo.
- `instructions/` — architecture and protocol specifications.
