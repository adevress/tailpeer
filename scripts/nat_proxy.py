#!/usr/bin/env python3
"""Small userspace UDP NAT emulator for tailpeer CLI end-to-end tests.

The tailpeer NAT gateway hook wraps every datagram in a 20-byte envelope
(version, reserved, 16-byte IPv6 address, 2-byte big-endian port, payload).
This process listens on an internal port for those envelopes, forwards the
payload from one or more public UDP sockets to the decoded target, and only lets
inbound traffic through from peers the internal host has already sent to.

Supported NAT modes (--mode):
  cone           Address+port-restricted cone NAT (single public port; default).
  symmetric-seq  Endpoint-dependent symmetric NAT allocating sequential ports
                 (base, base+stride, base+2*stride, ...) per destination.
  symmetric-rand Endpoint-dependent symmetric NAT allocating random ports
                 per destination from a configurable range.
"""

import argparse
import random
import select
import socket
import struct
import sys
import time

ENVELOPE_SIZE = 20


def encode_v4_endpoint(ip: str, port: int) -> bytes:
    packed = socket.inet_aton(ip)
    return bytes([1, 0]) + bytes(10) + b"\xff\xff" + packed + struct.pack("!H", port)


def decode_envelope(data: bytes):
    if len(data) < ENVELOPE_SIZE or data[0] != 1:
        return None
    addr = data[2:18]
    port = struct.unpack("!H", data[18:20])[0]
    if addr[:10] == bytes(10) and addr[10:12] == b"\xff\xff":
        ip = socket.inet_ntoa(addr[12:16])
    else:
        ip = socket.inet_ntop(socket.AF_INET6, addr)
    return ip, port, data[ENVELOPE_SIZE:]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--internal-port", type=int, required=True)
    parser.add_argument("--public-port", type=int, required=True)
    parser.add_argument("--mode", choices=["cone", "symmetric-seq", "symmetric-rand"], default="cone")
    parser.add_argument("--stride", type=int, default=1)
    parser.add_argument("--rand-min", type=int, default=30000)
    parser.add_argument("--rand-max", type=int, default=60000)
    parser.add_argument("--mapping-timeout", type=float, default=0.0)
    parser.add_argument("--drop-inbound", action="store_true")
    parser.add_argument("--bind", default="127.0.0.1")
    args = parser.parse_args()

    internal = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    internal.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    internal.bind((args.bind, args.internal_port))

    # Cone mode uses one public socket; symmetric modes allocate one socket per
    # destination (ip, port) tuple.
    public = None
    if args.mode == "cone":
        public = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        public.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        public.bind((args.bind, args.public_port))

    client_addr = None
    allowed_out = {}  # (ip, port) -> last_tx_time (cone mode)
    sym_by_dest = {}  # (ip, port) -> (sock, last_tx_time)
    sym_by_sock = {}  # sock -> (ip, port)
    next_seq_port = args.public_port

    def alloc_sym_socket(dest):
        nonlocal next_seq_port
        for _ in range(256):
            if args.mode == "symmetric-seq":
                port = next_seq_port
                next_seq_port += max(1, args.stride)
                if next_seq_port > 65000:
                    next_seq_port = args.public_port
            else:
                port = random.randint(args.rand_min, args.rand_max)
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((args.bind, port))
                return sock
            except OSError:
                sock.close()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((args.bind, 0))
        return sock

    print(
        f"nat-proxy mode={args.mode} internal={args.bind}:{args.internal_port} public={args.bind}:{args.public_port}",
        flush=True,
    )
    while True:
        now = time.monotonic()
        if args.mapping_timeout > 0.0:
            expired = [d for d, ts in list(allowed_out.items()) if now - ts > args.mapping_timeout]
            for d in expired:
                allowed_out.pop(d, None)
            expired_sym = [d for d, (_, ts) in list(sym_by_dest.items()) if now - ts > args.mapping_timeout]
            for d in expired_sym:
                sock, _ = sym_by_dest.pop(d)
                sym_by_sock.pop(sock, None)
                sock.close()

        watch = [internal]
        if public is not None:
            watch.append(public)
        watch.extend(sym_by_sock.keys())

        timeout = 0.5 if args.mapping_timeout > 0.0 else None
        readable, _, _ = select.select(watch, [], [], timeout)
        for sock in readable:
            data, src = sock.recvfrom(65535)
            if sock is internal:
                decoded = decode_envelope(data)
                if decoded is None:
                    continue
                ip, port, payload = decoded
                client_addr = src
                dest = (ip, port)
                now = time.monotonic()
                if args.mode == "cone":
                    allowed_out[dest] = now
                    try:
                        public.sendto(payload, dest)
                    except OSError as error:
                        print(f"nat-proxy outbound error: {error}", file=sys.stderr, flush=True)
                else:
                    entry = sym_by_dest.get(dest)
                    if entry is None:
                        out_sock = alloc_sym_socket(dest)
                        sym_by_dest[dest] = (out_sock, now)
                        sym_by_sock[out_sock] = dest
                    else:
                        out_sock = entry[0]
                        sym_by_dest[dest] = (out_sock, now)
                    try:
                        out_sock.sendto(payload, dest)
                    except OSError as error:
                        print(f"nat-proxy outbound error: {error}", file=sys.stderr, flush=True)
            else:
                if args.drop_inbound or client_addr is None:
                    continue
                if args.mode == "cone":
                    if src not in allowed_out:
                        continue
                else:
                    expected_dest = sym_by_sock.get(sock)
                    if expected_dest is None or src != expected_dest:
                        continue
                try:
                    envelope = encode_v4_endpoint(src[0], src[1]) + data
                    internal.sendto(envelope, client_addr)
                except OSError as error:
                    print(f"nat-proxy inbound error: {error}", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
