#!/usr/bin/env python3

"""Minimal rpcinfo-compatible utility for Python 3.

Supported operations:
- `rpcinfo.py -p [host]`
- `rpcinfo.py -T tcp|udp -p host`
- `rpcinfo.py -t host program version`
- `rpcinfo.py -u host program version`
"""

from __future__ import annotations

import argparse
import random
import socket
import struct
import sys
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple


PMAP_PROG = 100000
PMAP_VERS = 2
PMAPPROC_NULL = 0
PMAPPROC_SET = 1
PMAPPROC_UNSET = 2
PMAPPROC_GETPORT = 3
PMAPPROC_DUMP = 4

IPPROTO_TCP = 6
IPPROTO_UDP = 17
RPCBIND_PORT = 111

MSG_TYPE_CALL = 0
MSG_TYPE_REPLY = 1
RPC_VERSION = 2
REPLY_ACCEPTED = 0
SUCCESS = 0
AUTH_NULL = 0

KNOWN_PROGRAMS = {
    100000: "portmapper",
    100003: "nfs",
    100005: "mountd",
    100021: "nlockmgr",
    100024: "status",
    100227: "nfs_acl",
}


class RpcError(RuntimeError):
    """RPC protocol or transport error."""


@dataclass
class SocksProxy:
    host: str
    port: int


@dataclass
class Mapping:
    program: int
    version: int
    protocol: int
    port: int

    @property
    def protocol_name(self) -> str:
        if self.protocol == IPPROTO_TCP:
            return "tcp"
        if self.protocol == IPPROTO_UDP:
            return "udp"
        return str(self.protocol)

    @property
    def service_name(self) -> str:
        return KNOWN_PROGRAMS.get(self.program, "-")


def xdr_uint(value: int) -> bytes:
    return struct.pack(">I", value & 0xFFFFFFFF)


def xdr_enum(value: int) -> bytes:
    return xdr_uint(value)


def xdr_opaque(data: bytes) -> bytes:
    padding = (-len(data)) % 4
    return xdr_uint(len(data)) + data + (b"\x00" * padding)


def build_rpc_call(xid: int, program: int, version: int, procedure: int, payload: bytes = b"") -> bytes:
    return b"".join(
        [
            xdr_uint(xid),
            xdr_enum(MSG_TYPE_CALL),
            xdr_uint(RPC_VERSION),
            xdr_uint(program),
            xdr_uint(version),
            xdr_uint(procedure),
            xdr_enum(AUTH_NULL),
            xdr_opaque(b""),
            xdr_enum(AUTH_NULL),
            xdr_opaque(b""),
            payload,
        ]
    )


def build_record_marked(message: bytes) -> bytes:
    return struct.pack(">I", 0x80000000 | len(message)) + message


def recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RpcError("unexpected EOF while reading RPC reply")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_record_marked(sock: socket.socket) -> bytes:
    fragments = []
    while True:
        header = recv_exact(sock, 4)
        marker = struct.unpack(">I", header)[0]
        last = bool(marker & 0x80000000)
        size = marker & 0x7FFFFFFF
        fragments.append(recv_exact(sock, size))
        if last:
            return b"".join(fragments)


def recv_socks_response(sock: socket.socket, size: int) -> bytes:
    return recv_exact(sock, size)


class XdrReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def read_uint(self) -> int:
        if self.offset + 4 > len(self.data):
            raise RpcError("short XDR field")
        value = struct.unpack(">I", self.data[self.offset : self.offset + 4])[0]
        self.offset += 4
        return value

    def read_opaque(self) -> bytes:
        length = self.read_uint()
        padded = (length + 3) & ~3
        if self.offset + padded > len(self.data):
            raise RpcError("short XDR opaque field")
        value = self.data[self.offset : self.offset + length]
        self.offset += padded
        return value

    def remaining(self) -> bytes:
        return self.data[self.offset :]


def parse_rpc_reply(data: bytes, expected_xid: int) -> bytes:
    reader = XdrReader(data)
    xid = reader.read_uint()
    if xid != expected_xid:
        raise RpcError(f"RPC xid mismatch: expected {expected_xid}, got {xid}")

    msg_type = reader.read_uint()
    if msg_type != MSG_TYPE_REPLY:
        raise RpcError(f"unexpected RPC message type: {msg_type}")

    reply_stat = reader.read_uint()
    if reply_stat != REPLY_ACCEPTED:
        raise RpcError(f"RPC call rejected with status {reply_stat}")

    reader.read_uint()
    reader.read_opaque()
    accept_stat = reader.read_uint()
    if accept_stat != SUCCESS:
        raise RpcError(f"RPC call failed with accept status {accept_stat}")
    return reader.remaining()


def parse_socks_proxy(value: str) -> SocksProxy:
    host, sep, port_text = value.rpartition(":")
    if not sep or not host or not port_text:
        raise argparse.ArgumentTypeError("proxy must be in host:port form")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid proxy port: {exc}") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("proxy port must be between 1 and 65535")
    return SocksProxy(host=host, port=port)


def pack_socks_target(host: str, port: int) -> bytes:
    try:
        packed_ip = socket.inet_aton(host)
        return b"\x01" + packed_ip + struct.pack(">H", port)
    except OSError:
        host_bytes = host.encode("idna")
        if len(host_bytes) > 255:
            raise RpcError("SOCKS target hostname is too long")
        return b"\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack(">H", port)


def connect_via_socks5(sock: socket.socket, host: str, port: int) -> None:
    sock.sendall(b"\x05\x01\x00")
    greeting = recv_socks_response(sock, 2)
    if greeting != b"\x05\x00":
        raise RpcError("SOCKS5 proxy does not accept no-authentication mode")

    sock.sendall(b"\x05\x01\x00" + pack_socks_target(host, port))
    reply = recv_socks_response(sock, 4)
    if reply[0] != 0x05:
        raise RpcError("invalid SOCKS5 proxy response")
    if reply[1] != 0x00:
        raise RpcError(f"SOCKS5 connect failed with status {reply[1]}")

    atyp = reply[3]
    if atyp == 0x01:
        recv_socks_response(sock, 6)
    elif atyp == 0x03:
        length = recv_socks_response(sock, 1)[0]
        recv_socks_response(sock, length + 2)
    elif atyp == 0x04:
        recv_socks_response(sock, 18)
    else:
        raise RpcError(f"unknown SOCKS5 address type {atyp}")


def connect_via_socks4a(sock: socket.socket, host: str, port: int) -> None:
    user_id = b""
    try:
        packed_ip = socket.inet_aton(host)
        request = b"\x04\x01" + struct.pack(">H", port) + packed_ip + user_id + b"\x00"
    except OSError:
        host_bytes = host.encode("idna")
        request = (
            b"\x04\x01"
            + struct.pack(">H", port)
            + b"\x00\x00\x00\x01"
            + user_id
            + b"\x00"
            + host_bytes
            + b"\x00"
        )
    sock.sendall(request)
    reply = recv_socks_response(sock, 8)
    if reply[1] != 0x5A:
        raise RpcError(f"SOCKS4 connect failed with status {reply[1]}")


def create_tcp_connection(host: str, port: int, socks_proxy: Optional[SocksProxy]) -> socket.socket:
    if socks_proxy is None:
        return socket.create_connection((host, port), timeout=3.0)

    sock = socket.create_connection((socks_proxy.host, socks_proxy.port), timeout=3.0)
    try:
        connect_via_socks5(sock, host, port)
    except RpcError:
        sock.close()
        sock = socket.create_connection((socks_proxy.host, socks_proxy.port), timeout=3.0)
        connect_via_socks4a(sock, host, port)
    return sock


def rpc_call_tcp(
    host: str,
    program: int,
    version: int,
    procedure: int,
    payload: bytes = b"",
    port: int = RPCBIND_PORT,
    socks_proxy: Optional[SocksProxy] = None,
) -> bytes:
    xid = random.getrandbits(32)
    message = build_rpc_call(xid, program, version, procedure, payload)
    with create_tcp_connection(host, port, socks_proxy) as sock:
        sock.sendall(build_record_marked(message))
        reply = recv_record_marked(sock)
    return parse_rpc_reply(reply, xid)


def rpc_call_udp(host: str, program: int, version: int, procedure: int, payload: bytes = b"", port: int = RPCBIND_PORT) -> bytes:
    xid = random.getrandbits(32)
    message = build_rpc_call(xid, program, version, procedure, payload)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3.0)
        sock.sendto(message, (host, port))
        reply, _ = sock.recvfrom(65535)
    return parse_rpc_reply(reply, xid)


def parse_dump_reply(payload: bytes) -> List[Mapping]:
    reader = XdrReader(payload)
    mappings: List[Mapping] = []
    while True:
        has_value = reader.read_uint()
        if has_value == 0:
            return mappings
        mappings.append(
            Mapping(
                program=reader.read_uint(),
                version=reader.read_uint(),
                protocol=reader.read_uint(),
                port=reader.read_uint(),
            )
        )


def fetch_mappings(
    host: str,
    transport: Optional[str] = None,
    socks_proxy: Optional[SocksProxy] = None,
) -> Tuple[str, List[Mapping]]:
    attempts: Iterable[str]
    if transport is None:
        attempts = ("tcp",) if socks_proxy else ("tcp", "udp")
    else:
        attempts = (transport,)

    last_error: Optional[Exception] = None
    for proto in attempts:
        try:
            if proto == "tcp":
                payload = rpc_call_tcp(
                    host,
                    PMAP_PROG,
                    PMAP_VERS,
                    PMAPPROC_DUMP,
                    socks_proxy=socks_proxy,
                )
            elif proto == "udp":
                if socks_proxy:
                    raise RpcError("SOCKS proxy support is only available for TCP operations")
                payload = rpc_call_udp(host, PMAP_PROG, PMAP_VERS, PMAPPROC_DUMP)
            else:
                raise RpcError(f"unsupported transport: {proto}")
            return proto, parse_dump_reply(payload)
        except (OSError, RpcError) as exc:
            last_error = exc
    if last_error is None:
        raise RpcError("no transports attempted")
    raise RpcError(f"unable to query rpcbind on {host}: {last_error}")


def get_service_port(
    host: str,
    program: int,
    version: int,
    protocol: int,
    socks_proxy: Optional[SocksProxy] = None,
) -> int:
    payload = b"".join(
        [xdr_uint(program), xdr_uint(version), xdr_uint(protocol), xdr_uint(0)]
    )
    if protocol == IPPROTO_TCP:
        reply = rpc_call_tcp(
            host,
            PMAP_PROG,
            PMAP_VERS,
            PMAPPROC_GETPORT,
            payload,
            socks_proxy=socks_proxy,
        )
    elif protocol == IPPROTO_UDP:
        if socks_proxy:
            raise RpcError("SOCKS proxy support is only available for TCP operations")
        reply = rpc_call_udp(host, PMAP_PROG, PMAP_VERS, PMAPPROC_GETPORT, payload)
    else:
        raise RpcError(f"unsupported protocol number: {protocol}")
    return XdrReader(reply).read_uint()


def null_probe(
    host: str,
    program: int,
    version: int,
    transport: str,
    socks_proxy: Optional[SocksProxy] = None,
) -> int:
    if transport == "tcp":
        protocol = IPPROTO_TCP
        port = get_service_port(host, program, version, protocol, socks_proxy=socks_proxy)
        if port == 0:
            raise RpcError(f"program {program} version {version} is not registered for tcp")
        rpc_call_tcp(host, program, version, PMAPPROC_NULL, port=port, socks_proxy=socks_proxy)
        return port

    if transport == "udp":
        if socks_proxy:
            raise RpcError("SOCKS proxy support is only available for TCP operations")
        protocol = IPPROTO_UDP
        port = get_service_port(host, program, version, protocol)
        if port == 0:
            raise RpcError(f"program {program} version {version} is not registered for udp")
        rpc_call_udp(host, program, version, PMAPPROC_NULL, port=port)
        return port

    raise RpcError(f"unsupported transport: {transport}")


def print_mappings(host: str, transport: Optional[str], socks_proxy: Optional[SocksProxy]) -> int:
    used_transport, mappings = fetch_mappings(host, transport, socks_proxy=socks_proxy)
    print("   program vers proto   port  service")
    for item in sorted(mappings, key=lambda m: (m.program, m.version, m.protocol, m.port)):
        print(
            f"{item.program:10d} {item.version:4d} {item.protocol_name:>4} {item.port:6d}  {item.service_name}"
        )
    if not mappings:
        print(f"No RPC programs registered on {host} via {used_transport}.")
    return 0


def run_null_probe(
    host: str,
    program: int,
    version: int,
    transport: str,
    socks_proxy: Optional[SocksProxy],
) -> int:
    port = null_probe(host, program, version, transport, socks_proxy=socks_proxy)
    print(
        f"program {program} version {version} ready and waiting on {transport} port {port}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Minimal rpcinfo-compatible utility implemented in Python 3."
    )
    parser.add_argument(
        "-p",
        dest="portmap_host",
        nargs="?",
        const="localhost",
        help="dump portmapper registrations from host (default: localhost)",
    )
    parser.add_argument(
        "-T",
        dest="transport_dump",
        choices=("tcp", "udp"),
        help="use the selected transport while dumping registrations",
    )
    parser.add_argument(
        "-t",
        dest="tcp_probe",
        nargs=3,
        metavar=("host", "program", "version"),
        help="probe a registered RPC service over TCP using procedure NULL",
    )
    parser.add_argument(
        "-u",
        dest="udp_probe",
        nargs=3,
        metavar=("host", "program", "version"),
        help="probe a registered RPC service over UDP using procedure NULL",
    )
    parser.add_argument(
        "-s",
        "--socks",
        dest="socks_proxy",
        type=parse_socks_proxy,
        help="route TCP requests through a SOCKS4/SOCKS5 proxy at host:port",
    )
    return parser


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = build_parser()
    if not argv:
        parser.print_help(sys.stdout)
        raise SystemExit(0)
    args = parser.parse_args(argv)

    if args.transport_dump and args.portmap_host is None:
        parser.error("-T requires -p host")
    if args.socks_proxy and args.transport_dump == "udp":
        parser.error("--socks cannot be used with -T udp")
    if args.socks_proxy and args.udp_probe:
        parser.error("--socks cannot be used with -u")

    probe_flags = int(args.tcp_probe is not None) + int(args.udp_probe is not None)
    dump_flags = int(args.portmap_host is not None)
    if probe_flags + dump_flags > 1:
        parser.error("choose only one of -p, -t, or -u")

    return args


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    try:
        if args.tcp_probe:
            host, program, version = args.tcp_probe
            return run_null_probe(host, int(program), int(version), "tcp", args.socks_proxy)

        if args.udp_probe:
            host, program, version = args.udp_probe
            return run_null_probe(host, int(program), int(version), "udp", args.socks_proxy)

        host = args.portmap_host if args.portmap_host is not None else "localhost"
        return print_mappings(host, args.transport_dump, args.socks_proxy)
    except ValueError as exc:
        print(f"invalid numeric argument: {exc}", file=sys.stderr)
        return 2
    except (OSError, RpcError) as exc:
        print(f"rpcinfo.py: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
