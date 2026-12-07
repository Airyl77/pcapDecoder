"""Split decoded captures per subscriber.

Every Diameter message that carries a Session-Id is grouped into its session,
and each session is assigned to its subscriber: the Subscription-Id-Data of
its requests, preferring END_USER_E164 (the MSISDN). Each subscriber gets a
directory with two files, seen from the mediation app under test:

  input.jsonl   messages sent *to* the mediation app: the operator's requests
                (what `diamemu replay --input` sends) and the OCS's answers
  output.jsonl  messages the mediation app sent: its requests to the OCS and
                its answers to the operator, i.e. the expected results

A message belongs to output when its Origin-Realm is the mediation app's realm.
Capture copies (the same message seen at several tap points, also on both
sides of a relay, which rewrites Hop-by-Hop but keeps End-to-End) are kept once.
Messages keep the stage 1 JSON format; meta gains "capture" (the source name).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

MEDIATION_REALM = "ipbb.prod.be"
SUBSCRIPTION_ID_E164 = 0
CC_REQUEST_TERMINATE = 3
UNKNOWN = "unknown"


def _top(doc: dict, name: str) -> Any:
    for a in doc["avps"]:
        if a.get("name") == name:
            return a.get("value")
    return None


def _subscribers(doc: dict) -> list[tuple[int | None, str]]:
    """(Subscription-Id-Type, Subscription-Id-Data) pairs of a message."""
    found = []
    for a in doc["avps"]:
        if a.get("name") != "Subscription-Id":
            continue
        kids = {c.get("name"): c.get("value") for c in a.get("children", [])}
        data = kids.get("Subscription-Id-Data")
        if isinstance(data, str) and data:
            kind = kids.get("Subscription-Id-Type")
            found.append((kind if isinstance(kind, int) else None, data))
    return found


def _subscriber_of(docs: list[dict]) -> str:
    pairs = [p for d in docs for p in _subscribers(d)]
    for kind, data in pairs:
        if kind == SUBSCRIPTION_ID_E164:
            return data
    return pairs[0][1] if pairs else UNKNOWN


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.+-]", "_", name) or "_"


def load_messages(paths: Iterable[str | Path]) -> tuple[list[dict], int]:
    """Read messages.jsonl files, tag each message with its capture, drop copies."""
    seen: set[tuple] = set()
    docs: list[dict] = []
    copies = 0
    for path in paths:
        path = Path(path)
        capture = path.parent.name if path.name == "messages.jsonl" else path.stem
        with path.open(encoding="utf-8") as f:
            for line in f:
                doc = json.loads(line)
                h = doc["header"]
                key = (
                    _top(doc, "Session-Id"),
                    _top(doc, "Origin-Host"),
                    _top(doc, "CC-Request-Number"),
                    h["command_code"],
                    h["flags"]["request"],
                    # not Hop-by-Hop: a relay between tap points rewrites it
                    h["end_to_end"],
                )
                if key in seen:
                    copies += 1
                    continue
                seen.add(key)
                doc["meta"].setdefault("capture", capture)  # split files already carry it
                docs.append(doc)
    docs.sort(key=lambda d: d["meta"]["ts"])
    return docs, copies


def split_by_subscriber(
    inputs: Iterable[str | Path],
    outdir: str | Path,
    mediation_realm: str = MEDIATION_REALM,
    only: Iterable[str] | None = None,
) -> dict:
    """Write <outdir>/<subscriber>/{input,output}.jsonl and <outdir>/index.json."""
    inputs = [str(p) for p in inputs]
    docs, copies = load_messages(inputs)
    sessions: dict[str, list[dict]] = defaultdict(list)
    no_session = 0
    for doc in docs:
        sid = _top(doc, "Session-Id")
        if sid is None:  # CER, DWR, DPR: connection-level, no subscriber
            no_session += 1
            continue
        sessions[sid].append(doc)

    wanted = set(only) if only else None
    by_sub: dict[str, list[tuple[str, list[dict]]]] = defaultdict(list)
    for sid, msgs in sessions.items():
        sub = _subscriber_of(msgs)
        if wanted is None or sub in wanted:
            by_sub[sub].append((sid, msgs))

    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    index: dict[str, Any] = {}
    for sub, items in sorted(by_sub.items()):
        d = out / _safe(sub)
        d.mkdir(exist_ok=True)
        merged = sorted((m for _, msgs in items for m in msgs), key=lambda m: m["meta"]["ts"])
        counts = {"input": 0, "output": 0}
        with (
            (d / "input.jsonl").open("w", encoding="utf-8") as fin,
            (d / "output.jsonl").open("w", encoding="utf-8") as fout,
        ):
            for m in merged:
                side = "output" if _top(m, "Origin-Realm") == mediation_realm else "input"
                (fout if side == "output" else fin).write(json.dumps(m) + "\n")
                counts[side] += 1
        index[sub] = {
            "directory": d.name,
            "messages": counts,
            "sessions": [_session_summary(sid, msgs, mediation_realm) for sid, msgs in items],
        }

    summary = {
        "inputs": inputs,
        "mediation_realm": mediation_realm,
        "messages": len(docs),
        "copies_dropped": copies,
        "without_session": no_session,
        "sessions": sum(len(v["sessions"]) for v in index.values()),
        "subscribers": len(index),
    }
    (out / "index.json").write_text(
        json.dumps({"summary": summary, "subscribers": index}, indent=1), encoding="utf-8"
    )
    return summary


def _session_summary(sid: str, msgs: list[dict], mediation_realm: str) -> dict:
    requests = [m for m in msgs if m["header"]["flags"]["request"]]
    incoming = [m for m in requests if _top(m, "Origin-Realm") != mediation_realm]
    types = [_top(m, "CC-Request-Type") for m in incoming or requests]
    return {
        "session_id": sid,
        "captures": sorted({m["meta"]["capture"] for m in msgs}),
        "start": msgs[0]["meta"].get("time"),
        "operator_requests": len(incoming),
        "request_types": types,
        "terminated": CC_REQUEST_TERMINATE in types,
        "messages": len(msgs),
    }
