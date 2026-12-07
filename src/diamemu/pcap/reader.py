"""Minimal pcap and pcapng file reader."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

_PCAP_MAGIC = {
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


@dataclass
class Packet:
    number: int
    ts: float
    linktype: int
    data: bytes
    truncated: bool = False


def read_packets(path: str | Path) -> Iterator[Packet]:
    data = Path(path).read_bytes()
    if data[:4] in _PCAP_MAGIC:
        return _read_pcap(data)
    if data[:4] == _PCAPNG_SHB:
        return _read_pcapng(data)
    raise ValueError(f"{path}: not a pcap or pcapng file")


def _read_pcap(data: bytes) -> Iterator[Packet]:
    endian, frac = _PCAP_MAGIC[data[:4]]
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    record = struct.Struct(endian + "IIII")
    off, number = 24, 0
    while off + record.size <= len(data):
        sec, sub, incl, orig = record.unpack_from(data, off)
        off += record.size
        number += 1
        yield Packet(number, sec + sub * frac, linktype, data[off : off + incl], incl < orig)
        off += incl


def _if_tsresol(options: bytes, endian: str) -> float:
    off = 0
    while off + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, off)
        if code == 0:
            break
        if code == 9 and length == 1:
            raw = options[off + 4]
            return 2.0 ** -(raw & 0x7F) if raw & 0x80 else 10.0**-raw
        off += 4 + ((length + 3) & ~3)
    return 1e-6


def _read_pcapng(data: bytes) -> Iterator[Packet]:
    endian = "<"
    interfaces: list[tuple[int, float]] = []
    off, number = 0, 0
    while off + 12 <= len(data):
        if data[off : off + 4] == _PCAPNG_SHB:
            endian = "<" if data[off + 8 : off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        btype, blen = struct.unpack_from(endian + "II", data, off)
        if blen < 12:
            raise ValueError(f"corrupt pcapng block at offset {off}")
        body = data[off + 8 : off + blen - 4]
        if btype == 1:  # interface description
            linktype = struct.unpack_from(endian + "H", body)[0]
            interfaces.append((linktype, _if_tsresol(body[8:], endian)))
        elif btype == 6:  # enhanced packet
            iface, hi, lo, cap, orig = struct.unpack_from(endian + "IIIII", body)
            linktype, res = interfaces[iface]
            number += 1
            yield Packet(number, ((hi << 32) | lo) * res, linktype, body[20 : 20 + cap], cap < orig)
        elif btype == 3:  # simple packet
            orig = struct.unpack_from(endian + "I", body)[0]
            linktype, _ = interfaces[0]
            number += 1
            pkt = body[4 : 4 + orig]
            yield Packet(number, 0.0, linktype, pkt, len(pkt) < orig)
        off += blen
