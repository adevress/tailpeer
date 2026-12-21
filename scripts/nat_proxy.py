#!/usr/bin/env python3
"""Small userspace UDP NAT emulator for tailpeer CLI end-to-end tests.

The tailpeer NAT gateway hook wraps every datagram in a 20-byte envelope
(version, reserved, 16-byte IPv6 address, 2-byte big-endian port, payload).
This process listens on an internal port for those envelopes, forwards the
payload from a fixed public UDP socket to the decoded target, and only lets
inbound traffic through from peers the internal host has already sent to
(symmetric/cone restricted NAT behaviour). Bind addresses are plain loopback
addresses so no privileges are required.
"""

import argparse
import select
import socket
import struct
import sys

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
    parser.add_argument("--drop-inbound", action="store_true")
    parser.add_argument("--bind", default="127.0.0.1")
    args = parser.parse_args()

    internal = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    internal.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    internal.bind((args.bind, args.internal_port))
    public = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    public.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    public.bind((args.bind, args.public_port))

    client_addr = None
    allowed_out = set()
    print(f"nat-proxy internal={args.bind}:{args.internal_port} public={args.bind}:{args.public_port}", flush=True)
    while True:
        readable, _, _ = select.select([internal, public], [], [])
        for sock in readable:
            data, src = sock.recvfrom(65535)
            if sock is internal:
                decoded = decode_envelope(data)
                if decoded is None:
                    continue
                ip, port, payload = decoded
                client_addr = src
                allowed_out.add((ip, port))
                try:
                    public.sendto(payload, (ip, port))
                except OSError as error:
                    print(f"nat-proxy outbound error: {error}", file=sys.stderr, flush=True)
            else:
                if args.drop_inbound:
                    continue
                if client_addr is None or src not in allowed_out:
                    continue
                try:
                    envelope = encode_v4_endpoint(src[0], src[1]) + data
                    internal.sendto(envelope, client_addr)
                except OSError as error:
                    print(f"nat-proxy inbound error: {error}", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
