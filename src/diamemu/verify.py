"""Checks of decoded messages against the dictionary.

Findings never stop decoding: real traffic often deviates from the dictionary,
and the point is to report that while keeping every byte of the message.
"""

from __future__ import annotations

from .codec import AVP_MANDATORY, AVP_PROTECTED, Avp, Message
from .dictionary import AvpDef, Dictionary

_LEVELS = {"malformed": "error", "unexpected_child": "info"}


def finding(kind: str, path: str, msg: str) -> dict:
    return {"level": _LEVELS.get(kind, "warning"), "kind": kind, "path": path, "msg": msg}


def check_header(msg: Message, dictionary: Dictionary) -> list[dict]:
    out = []
    if msg.version != 1:
        out.append(finding("malformed", "header", f"version {msg.version}"))
    if msg.error:
        out.append(finding("malformed", "header", msg.error))
    if dictionary.command_name(msg.command_code, msg.application_id) is None:
        out.append(finding("unknown_command", "header", f"command code {msg.command_code}"))
    if msg.application_id not in dictionary.applications:
        out.append(finding("unknown_application", "header", f"application id {msg.application_id}"))
    return out


def _check_bit(avp_flags: int, bit: int, rule: str, label: str, path: str) -> list[dict]:
    is_set = bool(avp_flags & bit)
    if rule == "must" and not is_set:
        return [finding("flag_mismatch", path, f"{label} bit must be set")]
    if rule == "mustnot" and is_set:
        return [finding("flag_mismatch", path, f"{label} bit must not be set")]
    return []


def check_avp(avp: Avp, defn: AvpDef | None, parent: AvpDef | None, path: str) -> list[dict]:
    if defn is None:
        vendor = avp.vendor_id or 0
        return [finding("unknown_avp", path, f"AVP {vendor}:{avp.code} not in dictionary")]
    out = []
    out += _check_bit(avp.flags, AVP_MANDATORY, defn.mandatory, "M", path)
    out += _check_bit(avp.flags, AVP_PROTECTED, defn.protected, "P", path)
    if avp.error:
        out.append(finding("malformed", path, avp.error))
    if parent is not None and parent.children and defn.name not in parent.children:
        # Grouped AVPs may be extended with *[AVP], so this is informational.
        out.append(finding("unexpected_child", path, f"not listed under {parent.name}"))
    return out
