"""Helpers for building and reading messages by AVP name."""

from __future__ import annotations

from .codec import FLAG_PROXIABLE, FLAG_REQUEST, Avp, Message
from .dictionary import Dictionary
from .jsonio import avp_value, dict_to_message

RESULT_SUCCESS = 2001
RESULT_COMMAND_UNSUPPORTED = 3001
RESULT_UNABLE_TO_COMPLY = 5012
RESULT_NO_COMMON_APPLICATION = 5010


def avp(name: str, value=None, children: list[dict] | None = None) -> dict:
    """An AVP in the JSON form, defined by name."""
    if children is not None:
        return {"name": name, "children": children}
    return {"name": name, "value": value}


def build(
    dictionary: Dictionary,
    command: str | int,
    application_id: int,
    avps: list[dict],
    *,
    request: bool,
    proxiable: bool = False,
) -> Message:
    code = command if isinstance(command, int) else dictionary.command_code(command)
    if code is None:
        raise ValueError(f"unknown command {command!r}")
    doc = {
        "header": {
            "flags": {"request": request, "proxiable": proxiable},
            "command_code": code,
            "application_id": application_id,
        },
        "avps": avps,
    }
    return dict_to_message(doc, dictionary)


def find(msg: Message | list[Avp], dictionary: Dictionary, name: str) -> Avp | None:
    defn = dictionary.avp_by_name(name)
    avps = msg.avps if isinstance(msg, Message) else msg
    for a in avps:
        if a.code == defn.code and (a.vendor_id or 0) == defn.vendor_id:
            return a
    return None


def value(msg: Message | list[Avp], dictionary: Dictionary, name: str, default=None):
    """Value of the first top-level AVP called name."""
    a = find(msg, dictionary, name)
    if a is None or a.children is not None:
        return default
    return avp_value(a, dictionary.avp(a.code, a.vendor_id or 0))


def result_code(msg: Message, dictionary: Dictionary) -> int | None:
    """Result-Code, or Experimental-Result-Code when that is used instead."""
    code = value(msg, dictionary, "Result-Code")
    if code is None:
        exp = find(msg, dictionary, "Experimental-Result")
        if exp is not None and exp.children:
            code = value(exp.children, dictionary, "Experimental-Result-Code")
    return code


def answer_flags(req: Message) -> int:
    return req.flags & FLAG_PROXIABLE & ~FLAG_REQUEST
