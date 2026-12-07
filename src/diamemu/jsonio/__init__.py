"""Conversion between wire Messages and the JSON document format.

A leaf AVP normally carries a typed "value". When that value would not
re-encode to the original bytes, "raw_hex" is added and takes precedence on
encoding, so a decoded message always reproduces its original bytes. Delete
"raw_hex" to make an edited "value" take effect.

Some dictionary types cover two wire forms. For those the form actually seen
is recorded in "encoding" when it isn't the type's usual one.
"""

from __future__ import annotations

from ..codec import (
    AVP_MANDATORY,
    AVP_PROTECTED,
    AVP_VENDOR,
    FLAG_ERROR,
    FLAG_PROXIABLE,
    FLAG_REQUEST,
    FLAG_RETRANSMITTED,
    Avp,
    Message,
    decode_value,
    encode_value,
)
from ..dictionary import AvpDef, Dictionary
from ..verify import check_avp, check_header, finding

_HEADER_FLAGS = {
    "request": FLAG_REQUEST,
    "proxiable": FLAG_PROXIABLE,
    "error": FLAG_ERROR,
    "retransmitted": FLAG_RETRANSMITTED,
}
_AVP_KNOWN_FLAGS = AVP_VENDOR | AVP_MANDATORY | AVP_PROTECTED
# IPAddress is written in the RFC 6733 Address form (family + address) unless a
# captured value used the bare 4/16-byte form, which "encoding": "ip" records.
_DEFAULT_ENCODING = {"text_or_octets": "utf8", "ip": "address"}


def _wire_form(kind: str, data: bytes) -> str:
    """Resolve a dictionary kind to the concrete encoding of this value."""
    if kind == "ip":
        return "ip" if len(data) in (4, 16) else "address"
    if kind == "text_or_octets":
        try:
            return "utf8" if data.decode("utf-8").isprintable() else "octets"
        except UnicodeDecodeError:
            return "octets"
    return kind


def avp_value(avp: Avp, defn: AvpDef | None):
    """Decode a leaf AVP's value as it would appear in JSON."""
    form = _wire_form(defn.kind if defn else "octets", avp.data)
    return decode_value(form, avp.data)


def _avp_to_dict(
    avp: Avp, dictionary: Dictionary, parent: AvpDef | None, prefix: str, findings: list[dict]
) -> dict:
    defn = dictionary.avp(avp.code, avp.vendor_id or 0)
    name = defn.name if defn else None
    path = f"{prefix}/{name or avp.code}"
    findings.extend(check_avp(avp, defn, parent, path))

    out: dict = {"code": avp.code}
    if name:
        out["name"] = name
    if avp.vendor_id is not None:
        out["vendor_id"] = avp.vendor_id
    out["flags"] = {"M": bool(avp.flags & AVP_MANDATORY), "P": bool(avp.flags & AVP_PROTECTED)}
    if avp.flags & ~_AVP_KNOWN_FLAGS & 0xFF:
        out["reserved_flags"] = avp.flags & ~_AVP_KNOWN_FLAGS & 0xFF
    out["type"] = defn.type_name if defn else "Unknown"

    if avp.children is not None:
        out["children"] = [_avp_to_dict(c, dictionary, defn, path, findings) for c in avp.children]
        return out

    kind = defn.kind if defn else "octets"
    if kind == "grouped":  # payload did not parse; check_avp reported it
        out["raw_hex"] = avp.data.hex()
        return out
    form = _wire_form(kind, avp.data)
    if form != _DEFAULT_ENCODING.get(kind, kind):
        out["encoding"] = form
    try:
        value = decode_value(form, avp.data)
        if encode_value(form, value) != avp.data:
            raise ValueError("value does not re-encode to the original bytes")
    except (ValueError, OverflowError, OSError) as exc:
        out.pop("encoding", None)
        out["raw_hex"] = avp.data.hex()
        type_name = defn.type_name if defn else "Unknown"
        findings.append(finding("raw_fallback", path, f"{type_name}: {exc}"))
        return out
    out["value"] = value
    if kind == "enum" and defn is not None:
        label = defn.enums.get(value)
        if label is not None:
            out["enum_name"] = label
        elif defn.enums:
            findings.append(finding("bad_enum", path, f"value {value} not in dictionary"))
    return out


def message_to_dict(msg: Message, dictionary: Dictionary, meta: dict | None = None) -> dict:
    findings = check_header(msg, dictionary)
    base = dictionary.command_name(msg.command_code, msg.application_id)
    suffix = "Request" if msg.is_request else "Answer"
    header = {
        "version": msg.version,
        "flags": {k: bool(msg.flags & bit) for k, bit in _HEADER_FLAGS.items()},
        "command_code": msg.command_code,
        "command_name": f"{base}-{suffix}" if base else None,
        "application_id": msg.application_id,
        "application_name": dictionary.application_name(msg.application_id),
        "hop_by_hop": msg.hop_by_hop,
        "end_to_end": msg.end_to_end,
    }
    if msg.flags & 0x0F:
        header["reserved_flags"] = msg.flags & 0x0F
    out: dict = {"meta": meta or {}, "header": header}
    prefix = header["command_name"] or str(msg.command_code)
    out["avps"] = [_avp_to_dict(a, dictionary, None, prefix, findings) for a in msg.avps]
    if msg.trailing:
        out["trailing_hex"] = msg.trailing.hex()
    if findings:
        out["findings"] = findings
    return out


def _dict_to_avp(d: dict, dictionary: Dictionary) -> Avp:
    """Build an Avp. "code" may be omitted, in which case "name" selects the definition."""
    if "code" in d:
        code, vendor = d["code"], d.get("vendor_id")
        defn = dictionary.avp(code, vendor or 0)
    else:
        defn = dictionary.avp_by_name(d["name"])
        if defn is None:
            raise ValueError(f"unknown AVP name {d['name']!r}")
        code, vendor = defn.code, d.get("vendor_id", defn.vendor_id or None)

    if "flags" in d:
        flags = AVP_MANDATORY if d["flags"].get("M") else 0
        flags |= AVP_PROTECTED if d["flags"].get("P") else 0
    else:
        flags = AVP_MANDATORY if defn is not None and defn.mandatory == "must" else 0
    flags |= d.get("reserved_flags", 0)

    avp = Avp(code=code, flags=flags, vendor_id=vendor)
    if "raw_hex" in d:
        avp.data = bytes.fromhex(d["raw_hex"])
    elif "children" in d:
        avp.children = [_dict_to_avp(c, dictionary) for c in d["children"]]
    else:
        kind = defn.kind if defn else "octets"
        kind = d.get("encoding") or _DEFAULT_ENCODING.get(kind, kind)
        value = d["value"]
        if kind == "enum" and isinstance(value, str) and defn is not None:
            resolved = defn.enum_value(value)
            if resolved is None:
                raise ValueError(f"{defn.name}: unknown enum name {value!r}")
            value = resolved
        avp.data = encode_value(kind, value)
    return avp


def dict_to_message(doc: dict, dictionary: Dictionary) -> Message:
    h = doc["header"]
    flags = h.get("reserved_flags", 0)
    for key, bit in _HEADER_FLAGS.items():
        if h["flags"].get(key):
            flags |= bit
    return Message(
        version=h.get("version", 1),
        flags=flags,
        command_code=h["command_code"],
        application_id=h["application_id"],
        hop_by_hop=h.get("hop_by_hop", 0),
        end_to_end=h.get("end_to_end", 0),
        avps=[_dict_to_avp(a, dictionary) for a in doc["avps"]],
        trailing=bytes.fromhex(doc.get("trailing_hex", "")),
    )
