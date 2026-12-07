"""pcap -> JSON pipeline: messages, request/answer index and verification report."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Collection
from datetime import UTC, datetime
from pathlib import Path

from .codec import encode_message, parse_message
from .dictionary import Dictionary
from .jsonio import dict_to_message, message_to_dict
from .pcap import ExtractStats, extract_messages
from .pcap.extract import DEFAULT_PORTS


def _meta(seq: int, raw) -> dict:
    return {
        "seq": seq,
        "frame": raw.frame,
        "ts": raw.ts,
        "time": datetime.fromtimestamp(raw.ts, tz=UTC).isoformat(),
        "transport": raw.transport,
        "src": raw.src,
        "dst": raw.dst,
        "flow": raw.flow,
        "connection": raw.connection,
    }


def _unknown_key(f: dict) -> str:
    return f["msg"].split()[1]  # "AVP <vendor>:<code> not in dictionary"


def _pair(requests: dict, answers: dict) -> dict:
    """Match requests to answers after the fact, since clock skew between tap
    points can put an answer ahead of its request (latency_ms then goes negative).
    """
    pairs, unanswered, unmatched = [], [], []
    for key in requests.keys() | answers.keys():
        reqs, ans = requests.get(key, []), answers.get(key, [])
        for (req_seq, req_ts), (ans_seq, ans_ts) in zip(reqs, ans, strict=False):
            latency = round((ans_ts - req_ts) * 1000, 3)
            pairs.append({"request": req_seq, "answer": ans_seq, "latency_ms": latency})
        unanswered += [s for s, _ in reqs[len(ans) :]]
        unmatched += [s for s, _ in ans[len(reqs) :]]
    pairs.sort(key=lambda p: p["request"])
    return {
        "pairs": pairs,
        "unanswered_requests": sorted(unanswered),
        "unmatched_answers": sorted(unmatched),
    }


def decode_pcap(
    pcap: str | Path,
    outdir: str | Path,
    dictionary: Dictionary,
    ports: Collection[int] = DEFAULT_PORTS,
    split: bool = False,
) -> dict:
    """Decode one capture into outdir and return the report."""
    pcap, outdir = Path(pcap), Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    stats = ExtractStats()

    by_command: Counter = Counter()
    by_flow: Counter = Counter()
    findings_by_kind: Counter = Counter()
    finding_samples: Counter = Counter()
    unknown_avps: Counter = Counter()
    roundtrip_failures: list[int] = []
    requests: defaultdict[tuple, list[tuple[int, float]]] = defaultdict(list)
    answers: defaultdict[tuple, list[tuple[int, float]]] = defaultdict(list)
    seq = 0

    with open(outdir / "messages.jsonl", "w", encoding="utf-8") as out:
        for raw in extract_messages(pcap, ports, stats):
            seq += 1
            msg = parse_message(raw.data, dictionary.is_grouped)
            doc = message_to_dict(msg, dictionary, _meta(seq, raw))

            if encode_message(dict_to_message(doc, dictionary)) != raw.data:
                roundtrip_failures.append(seq)

            header = doc["header"]
            by_command[header["command_name"] or f"unknown-{msg.command_code}"] += 1
            by_flow[raw.flow] += 1
            for f in doc.get("findings", ()):
                findings_by_kind[f["kind"]] += 1
                finding_samples[(f["kind"], f["path"], f["msg"])] += 1
                if f["kind"] == "unknown_avp":
                    unknown_avps[_unknown_key(f)] += 1

            key = (raw.connection, msg.hop_by_hop, msg.command_code)
            (requests if msg.is_request else answers)[key].append((seq, raw.ts))

            line = json.dumps(doc, ensure_ascii=False)
            out.write(line + "\n")
            if split:
                (outdir / "messages").mkdir(exist_ok=True)
                (outdir / "messages" / f"{seq:06d}.json").write_text(
                    json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8"
                )

    index = _pair(requests, answers)
    (outdir / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")

    report = {
        "input": str(pcap),
        "messages": seq,
        "by_command": dict(by_command.most_common()),
        "by_flow": dict(by_flow.most_common()),
        "findings_by_kind": dict(findings_by_kind.most_common()),
        "findings": [
            {"kind": k, "path": p, "msg": m, "count": c}
            for (k, p, m), c in finding_samples.most_common()
        ],
        "unknown_avps": dict(unknown_avps.most_common()),
        "roundtrip_failures": roundtrip_failures,
        "pairs": len(index["pairs"]),
        "unanswered_requests": len(index["unanswered_requests"]),
        "unmatched_answers": len(index["unmatched_answers"]),
        "transport": stats.as_dict(),
    }
    (outdir / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return report
