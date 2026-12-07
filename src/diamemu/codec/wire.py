"""Diameter wire format (RFC 6733): message header and AVP framing."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

HEADER_LEN = 20

FLAG_REQUEST = 0x80
FLAG_PROXIABLE = 0x40
FLAG_ERROR = 0x20
FLAG_RETRANSMITTED = 0x10

AVP_VENDOR = 0x80
AVP_MANDATORY = 0x40
AVP_PROTECTED = 0x20

IsGrouped = Callable[[int, int], bool]


class DiameterError(Exception):
    pass


@dataclass
class Avp:
    code: int
    flags: int = 0
    vendor_id: int | None = None
    data: bytes = b""
    children: list[Avp] | None = None
    error: str | None = None  # set when a grouped AVP's payload would not parse


@dataclass
class Message:
    command_code: int
    application_id: int
    flags: int = 0
    hop_by_hop: int = 0
    end_to_end: int = 0
    version: int = 1
    avps: list[Avp] = field(default_factory=list)
    trailing: bytes = b""  # bytes after the last AVP that could be framed
    error: str | None = None

    @property
    def is_request(self) -> bool:
        return bool(self.flags & FLAG_REQUEST)


def _parse_avps(buf: bytes, is_grouped: IsGrouped) -> tuple[list[Avp], int, str | None]:
    """Parse as many AVPs as possible; return (avps, bytes consumed, error)."""
    avps: list[Avp] = []
    off = 0
    while off < len(buf):
        if len(buf) - off < 8:
            return avps, off, f"{len(buf) - off} stray bytes after last AVP"
        code = int.from_bytes(buf[off : off + 4], "big")
        flags = buf[off + 4]
        length = int.from_bytes(buf[off + 5 : off + 8], "big")
        hdr = 12 if flags & AVP_VENDOR else 8
        if length < hdr or off + length > len(buf):
            return avps, off, f"AVP {code} has bad length {length}"
        vendor = int.from_bytes(buf[off + 8 : off + 12], "big") if flags & AVP_VENDOR else None
        data = bytes(buf[off + hdr : off + length])
        avp = Avp(code=code, flags=flags, vendor_id=vendor, data=data)
        if is_grouped(code, vendor or 0):
            children, _used, err = _parse_avps(data, is_grouped)
            if err is None:
                avp.children = children
            else:
                avp.error = err
        avps.append(avp)
        off += (length + 3) & ~3
    return avps, min(off, len(buf)), None


def parse_message(buf: bytes, is_grouped: IsGrouped) -> Message:
    if len(buf) < HEADER_LEN:
        raise DiameterError(f"message shorter than header: {len(buf)} bytes")
    length = int.from_bytes(buf[1:4], "big")
    if length != len(buf):
        raise DiameterError(f"header length {length} != {len(buf)} bytes supplied")
    msg = Message(
        version=buf[0],
        flags=buf[4],
        command_code=int.from_bytes(buf[5:8], "big"),
        application_id=int.from_bytes(buf[8:12], "big"),
        hop_by_hop=int.from_bytes(buf[12:16], "big"),
        end_to_end=int.from_bytes(buf[16:20], "big"),
    )
    body = bytes(buf[HEADER_LEN:])
    msg.avps, used, msg.error = _parse_avps(body, is_grouped)
    msg.trailing = body[used:]
    return msg


def _encode_avp(avp: Avp) -> bytes:
    data = _encode_avps(avp.children) if avp.children is not None else avp.data
    flags = avp.flags | AVP_VENDOR if avp.vendor_id is not None else avp.flags & ~AVP_VENDOR
    hdr = 12 if avp.vendor_id is not None else 8
    length = hdr + len(data)
    out = avp.code.to_bytes(4, "big") + bytes([flags]) + length.to_bytes(3, "big")
    if avp.vendor_id is not None:
        out += avp.vendor_id.to_bytes(4, "big")
    return out + data + b"\0" * (-length % 4)


def _encode_avps(avps: list[Avp]) -> bytes:
    return b"".join(_encode_avp(a) for a in avps)


def encode_message(msg: Message) -> bytes:
    body = _encode_avps(msg.avps) + msg.trailing
    return (
        bytes([msg.version])
        + (HEADER_LEN + len(body)).to_bytes(3, "big")
        + bytes([msg.flags])
        + msg.command_code.to_bytes(3, "big")
        + msg.application_id.to_bytes(4, "big")
        + msg.hop_by_hop.to_bytes(4, "big")
        + msg.end_to_end.to_bytes(4, "big")
        + body
    )
