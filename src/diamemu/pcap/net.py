"""Link, IP, TCP and SCTP header parsing."""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

from .reader import Packet

PROTO_TCP = 6
PROTO_SCTP = 132

_IPV6_EXT_HEADERS = {0, 43, 60}
_IPV6_FRAGMENT = 44
_VLAN_ETHERTYPES = {0x8100, 0x88A8, 0x9100}


@dataclass
class SctpData:
    tsn: int
    flags: int
    stream: int
    ssn: int
    ppid: int
    payload: bytes


@dataclass
class Segment:
    proto: int
    src: str
    dst: str
    sport: int
    dport: int
    # TCP
    seq: int = 0
    payload: bytes = b""
    # SCTP
    vtag: int = 0
    chunks: list[SctpData] = field(default_factory=list)


class IpFragment(Exception):
    """The packet is an IP fragment, which this reader does not reassemble."""


def _strip_link(pkt: Packet) -> tuple[bytes, int] | None:
    """Return (IP packet, ip version) or None if the packet isn't IP."""
    data = pkt.data
    if pkt.linktype == 1:  # Ethernet
        off, ethertype = 14, int.from_bytes(data[12:14], "big")
    elif pkt.linktype == 113:  # Linux cooked v1
        off, ethertype = 16, int.from_bytes(data[14:16], "big")
    elif pkt.linktype == 276:  # Linux cooked v2
        off, ethertype = 20, int.from_bytes(data[0:2], "big")
    elif pkt.linktype in (12, 14, 101):  # raw IP
        off, ethertype = 0, None
    elif pkt.linktype == 0:  # BSD loopback
        off, ethertype = 4, None
    else:
        return None
    while ethertype in _VLAN_ETHERTYPES:
        ethertype = int.from_bytes(data[off + 2:off + 4], "big")
        off += 4
    ip = data[off:]
    if not ip:
        return None
    if ethertype is None:
        version = ip[0] >> 4
    else:
        version = {0x0800: 4, 0x86DD: 6}.get(ethertype)
    return (ip, version) if version in (4, 6) else None


def _strip_ipv4(ip: bytes) -> tuple[str, str, int, bytes]:
    ihl = (ip[0] & 0x0F) * 4
    total = int.from_bytes(ip[2:4], "big")
    frag = int.from_bytes(ip[6:8], "big")
    if frag & 0x3FFF:  # MF set or non-zero offset
        raise IpFragment
    src = str(ipaddress.IPv4Address(ip[12:16]))
    dst = str(ipaddress.IPv4Address(ip[16:20]))
    return src, dst, ip[9], ip[ihl:total]  # total trims Ethernet padding


def _strip_ipv6(ip: bytes) -> tuple[str, str, int, bytes]:
    plen = int.from_bytes(ip[4:6], "big")
    proto = ip[6]
    src = str(ipaddress.IPv6Address(ip[8:24]))
    dst = str(ipaddress.IPv6Address(ip[24:40]))
    body = ip[40:40 + plen]
    while proto in _IPV6_EXT_HEADERS:
        proto, body = body[0], body[(body[1] + 1) * 8:]
    if proto == _IPV6_FRAGMENT:
        raise IpFragment
    return src, dst, proto, body


def _parse_sctp(seg: Segment, body: bytes) -> None:
    seg.vtag = int.from_bytes(body[4:8], "big")
    off = 12
    while off + 4 <= len(body):
        ctype, flags, length = struct.unpack_from(">BBH", body, off)
        if length < 4:
            break
        if ctype == 0 and length >= 16:  # DATA
            tsn, stream, ssn, ppid = struct.unpack_from(">IHHI", body, off + 4)
            seg.chunks.append(
                SctpData(tsn, flags, stream, ssn, ppid, bytes(body[off + 16:off + length]))
            )
        off += (length + 3) & ~3


def parse_packet(pkt: Packet) -> Segment | None:
    """Return the TCP or SCTP segment in pkt, or None for anything else.

    Raises IpFragment for IP fragments.
    """
    stripped = _strip_link(pkt)
    if stripped is None:
        return None
    ip, version = stripped
    src, dst, proto, body = _strip_ipv4(ip) if version == 4 else _strip_ipv6(ip)
    if proto not in (PROTO_TCP, PROTO_SCTP) or len(body) < 12:
        return None
    sport, dport = struct.unpack_from(">HH", body)
    seg = Segment(proto, src, dst, sport, dport)
    if proto == PROTO_TCP:
        seg.seq = int.from_bytes(body[4:8], "big")
        seg.payload = bytes(body[(body[12] >> 4) * 4:])
    else:
        _parse_sctp(seg, body)
    return seg
