"""Build an OCS emulator template file from recorded OCS answers.

The answers come from decoded messages: a subscriber's split files
(out/subscribers/<msisdn>/), a messages.jsonl from decode, or several of them.
For every CC-Request-Type, one real OCS answer (a CCA whose Origin-Realm is not
the mediation app's) becomes the template, so the emulator answers the way the
real OCS answered in that traffic. Successful answers (Result-Code 2001) are
preferred; otherwise the first answer of that type is used.

Values that must follow each request become placeholders: Session-Id,
Origin-Host, Origin-Realm, CC-Request-Type and CC-Request-Number. A top-level
Result-Code of 2001 becomes $result_code (so --result-code still works); other
codes stay as recorded. Event-Timestamp becomes $now when it was a live
timestamp; fixed values such as the real OCS's 1999 date on TERMINATE stay.
Request types without a recorded answer are taken from a base template file.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from ..split import MEDIATION_REALM, _subscriber_of, _top, load_messages

CMD_CREDIT_CONTROL = 272
RESULT_SUCCESS = 2001
LIVE_TIMESTAMP_WINDOW = 86400  # a timestamp within a day of capture time was "now"

PLACEHOLDERS = {
    "Session-Id": "$session_id",
    "Origin-Host": "$origin_host",
    "Origin-Realm": "$origin_realm",
    "CC-Request-Type": "$cc_request_type",
    "CC-Request-Number": "$cc_request_number",
}
COMMENT = (
    "CCA templates per CC-Request-Type, built by `diamemu template` from recorded "
    "OCS answers. Placeholders: $session_id $origin_host $origin_realm "
    "$cc_request_type $cc_request_number $result_code $now (current time + "
    "event_timestamp_offset)."
)


def _inputs(paths: Iterable[str | Path]) -> list[Path]:
    """A directory stands for a split subscriber: both files, because the requests that
    name the subscriber may be only in output.jsonl (mediation to OCS)."""
    out = []
    for p in map(Path, paths):
        if p.is_dir():
            out += [f for f in (p / "input.jsonl", p / "output.jsonl") if f.exists()]
        else:
            out.append(p)
    return out


def _clean(avp: dict) -> dict:
    """Keep what encoding needs; drop decode-only annotations."""
    a = {k: v for k, v in avp.items() if k not in ("type", "enum_name", "findings")}
    if "children" in a:
        a["children"] = [_clean(c) for c in a["children"]]
    return a


def _set_value(avp: dict, value: Any) -> None:
    avp["value"] = value
    avp.pop("raw_hex", None)  # raw bytes would override the placeholder
    avp.pop("encoding", None)


def _is_live(stamp: Any, captured_at: float) -> bool:
    if not isinstance(stamp, str):
        return False
    try:
        when = datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return False
    return abs(when - captured_at) <= LIVE_TIMESTAMP_WINDOW


def answer_to_template(doc: dict) -> list[dict]:
    avps = [_clean(a) for a in copy.deepcopy(doc["avps"])]
    for a in avps:  # top level only: MSCC keeps its own recorded Result-Code
        name = a.get("name")
        if name in PLACEHOLDERS:
            _set_value(a, PLACEHOLDERS[name])
        elif name == "Result-Code" and a.get("value") == RESULT_SUCCESS:
            _set_value(a, "$result_code")
        elif name == "Event-Timestamp" and _is_live(a.get("value"), doc["meta"]["ts"]):
            _set_value(a, "$now")
    return avps


def ocs_answers(
    inputs: Iterable[str | Path],
    mediation_realm: str = MEDIATION_REALM,
    subscribers: Iterable[str] | None = None,
) -> list[tuple[str, dict]]:
    """(subscriber, answer) for every recorded OCS CCA, in capture order."""
    docs, _ = load_messages(_inputs(inputs))
    sessions: dict[str, list[dict]] = {}
    for d in docs:
        sid = _top(d, "Session-Id")
        if sid is not None:
            sessions.setdefault(sid, []).append(d)
    wanted = set(subscribers) if subscribers else None
    found = []
    for msgs in sessions.values():
        sub = _subscriber_of(msgs)
        if wanted is not None and sub not in wanted:
            continue
        for d in msgs:
            h = d["header"]
            if (
                not h["flags"]["request"]
                and h["command_code"] == CMD_CREDIT_CONTROL
                and _top(d, "Origin-Realm") != mediation_realm
            ):
                found.append((sub, d))
    found.sort(key=lambda x: x[1]["meta"]["ts"])
    return found


def build_templates(
    inputs: Iterable[str | Path],
    base: str | Path | None = None,
    mediation_realm: str = MEDIATION_REALM,
    subscribers: Iterable[str] | None = None,
) -> tuple[dict, dict]:
    """Return (template file content, report)."""
    answers = ocs_answers(inputs, mediation_realm, subscribers)
    chosen: dict[int, tuple[str, dict]] = {}
    counts: dict[int, int] = {}
    for sub, d in answers:
        rtype = _top(d, "CC-Request-Type")
        if not isinstance(rtype, int):
            continue
        counts[rtype] = counts.get(rtype, 0) + 1
        current = chosen.get(rtype)
        ok = _top(d, "Result-Code") == RESULT_SUCCESS
        if current is None or (ok and _top(current[1], "Result-Code") != RESULT_SUCCESS):
            chosen[rtype] = (sub, d)

    content: dict[str, Any] = {"_comment": COMMENT}
    report: dict[str, Any] = {"answers": len(answers), "by_request_type": {}}
    for rtype, (sub, d) in sorted(chosen.items()):
        content[str(rtype)] = {
            "source": {
                "capture": d["meta"].get("capture"),
                "frame": d["meta"].get("frame"),
                "time": d["meta"].get("time"),
                "subscriber": sub,
                "session_id": _top(d, "Session-Id"),
                "result_code": _top(d, "Result-Code"),
            },
            "avps": answer_to_template(d),
        }
        report["by_request_type"][str(rtype)] = {
            "recorded": counts[rtype],
            "used": content[str(rtype)]["source"],
        }
    if base:
        base = Path(base)
        if base.is_absolute() and base.is_relative_to(Path.cwd()):
            base = base.relative_to(Path.cwd())
        base_data = json.loads(Path(base).read_text(encoding="utf-8"))
        for key, value in base_data.items():
            if not key.startswith("_") and key not in content:
                content[key] = {
                    "source": {"from_base": str(base), **value.get("source", {})},
                    "avps": value["avps"],
                }
                report["by_request_type"][key] = {"recorded": 0, "used": f"base {base}"}
    order = sorted((k for k in content if not k.startswith("_")), key=int)
    content = {"_comment": COMMENT, **{k: content[k] for k in order}}
    return content, report
