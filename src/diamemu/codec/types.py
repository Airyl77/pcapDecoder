"""AVP value (de)serialisation, keyed by the codec kind from the dictionary."""

from __future__ import annotations

import ipaddress
import struct
from datetime import datetime, timezone

NTP_UNIX_OFFSET = 2208988800  # seconds between 1900-01-01 and 1970-01-01

_STRUCT = {
    "int32": ">i",
    "int64": ">q",
    "uint32": ">I",
    "uint64": ">Q",
    "float32": ">f",
    "float64": ">d",
    "enum": ">i",
}


def decode_value(kind: str, data: bytes):
    """Return the JSON-friendly value, raising ValueError if data doesn't fit kind."""
    if kind in _STRUCT:
        fmt = _STRUCT[kind]
        if len(data) != struct.calcsize(fmt):
            raise ValueError(f"{kind} needs {struct.calcsize(fmt)} bytes, got {len(data)}")
        return struct.unpack(fmt, data)[0]
    if kind == "utf8":
        return data.decode("utf-8")
    if kind == "octets":
        return data.hex()
    if kind == "time":
        if len(data) != 4:
            raise ValueError(f"time needs 4 bytes, got {len(data)}")
        unix = int.from_bytes(data, "big") - NTP_UNIX_OFFSET
        return datetime.fromtimestamp(unix, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if kind == "address":
        if len(data) < 2:
            raise ValueError("address too short")
        family = int.from_bytes(data[:2], "big")
        if (family, len(data)) == (1, 6):
            return str(ipaddress.IPv4Address(data[2:]))
        if (family, len(data)) == (2, 18):
            return str(ipaddress.IPv6Address(data[2:]))
        raise ValueError(f"unsupported address family {family} with {len(data)} bytes")
    if kind == "ip":
        if len(data) == 4:
            return str(ipaddress.IPv4Address(data))
        if len(data) == 16:
            return str(ipaddress.IPv6Address(data))
        raise ValueError(f"ip needs 4 or 16 bytes, got {len(data)}")
    raise ValueError(f"unknown kind {kind}")


def encode_value(kind: str, value) -> bytes:
    if kind in _STRUCT:
        return struct.pack(_STRUCT[kind], value)
    if kind == "utf8":
        return value.encode("utf-8")
    if kind == "octets":
        return bytes.fromhex(value)
    if kind == "time":
        if isinstance(value, str):
            parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            value = int(parsed.timestamp()) + NTP_UNIX_OFFSET
        return struct.pack(">I", value)
    if kind == "address":
        addr = ipaddress.ip_address(value)
        return (1 if addr.version == 4 else 2).to_bytes(2, "big") + addr.packed
    if kind == "ip":
        return ipaddress.ip_address(value).packed
    raise ValueError(f"unknown kind {kind}")
