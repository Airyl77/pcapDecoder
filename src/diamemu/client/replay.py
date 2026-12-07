"""Operator emulator: replays decoded requests to the system under test.

Requests are selected from decoded captures, grouped into sessions and sent
with their original spacing (optionally sped up), at a fixed rate, or as fast
as possible. Within a session each request waits for the previous answer, as
a real client would.
"""

from __future__ import annotations

import asyncio
import copy
import fnmatch
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from ..dictionary import Dictionary
from ..jsonio import dict_to_message, message_to_dict
from ..messages import RESULT_SUCCESS, result_code, value
from ..peer import Identity, Peer, connect

log = logging.getLogger(__name__)

CC_REQUEST_INITIAL = 1


@dataclass
class ReplayConfig:
    target_host: str = "127.0.0.1"
    target_port: int = 3868
    local_host: str = ""
    local_port: int = 0  # fixed source port; then only one connection is possible
    inputs: list[str] = field(default_factory=list)
    # selection
    origin_hosts: list[str] = field(default_factory=lambda: ["*"])  # glob patterns
    destination_realm: str | None = None
    command_code: int = 272
    require_initial: bool = True
    limit_sessions: int = 0
    limit_requests: int = 0  # stop after N requests in total (sessions are cut short)
    # identity: "keep" opens one connection per original Origin-Host
    origin_host: str = "keep"
    origin_realm: str | None = None  # None keeps the original
    host_ip: str = "auto"
    product_name: str = "diamemu"
    # rewriting
    # "learn": the Origin-Host of the session's latest answer, wherever the
    # captured request had a Destination-Host (a cluster pins a session to the
    # node that answered its first, realm-routed request); or "keep", "drop", a host
    destination_host: str = "learn"
    event_timestamp: str = "now"  # "now" or "keep"
    # original MSISDN -> replacement, applied inside every text AVP value
    msisdn_map: dict[str, str] = field(default_factory=dict)
    # pacing
    pacing: str = "original"  # "original", "rate" or "asap"
    speed: float = 1.0
    rate: float = 10.0
    max_sessions: int = 0  # concurrent sessions, 0 = unlimited
    timeout: float = 5.0
    success_codes: list[int] = field(default_factory=lambda: [RESULT_SUCCESS])
    connect_retries: int = 3


def load_config(path: str | Path | None, **overrides) -> ReplayConfig:
    data = {}
    if path:
        text = Path(path).read_text(encoding="utf-8")
        if str(path).endswith((".yaml", ".yml")):
            import yaml  # optional dependency

            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text)
    data.update({k: v for k, v in overrides.items() if v is not None})
    known = ReplayConfig.__dataclass_fields__
    unknown = set(data) - set(known)
    if unknown:
        raise ValueError(f"unknown config keys: {sorted(unknown)}")
    return ReplayConfig(**data)


# ---- selection ---------------------------------------------------------


def _top(doc: dict, name: str):
    for a in doc["avps"]:
        if a.get("name") == name:
            return a.get("value")
    return None


@dataclass
class Session:
    original_id: str
    origin_host: str
    requests: list[dict]


def _selected(doc: dict, cfg: ReplayConfig) -> bool:
    h = doc["header"]
    if not h["flags"]["request"] or h["command_code"] != cfg.command_code:
        return False
    host = _top(doc, "Origin-Host") or ""
    if not any(fnmatch.fnmatchcase(host, p) for p in cfg.origin_hosts):
        return False
    return cfg.destination_realm is None or _top(doc, "Destination-Realm") == cfg.destination_realm


def select_sessions(cfg: ReplayConfig) -> tuple[list[Session], dict]:
    """Pick the requests to replay. Returns (sessions, selection stats).

    A request captured at two tap points (e.g. either side of NAT) appears
    under different addresses; such copies are dropped by message identity.
    """
    seen: set[tuple] = set()
    docs: list[dict] = []
    stats = {"selected": 0, "copies_dropped": 0, "sessions": 0, "sessions_without_initial": 0}
    for path in cfg.inputs:
        with open(path, encoding="utf-8") as f:
            for line in f:
                doc = json.loads(line)
                if not _selected(doc, cfg):
                    continue
                h = doc["header"]
                key = (
                    _top(doc, "Session-Id"),
                    _top(doc, "CC-Request-Number"),
                    h["hop_by_hop"],
                    h["end_to_end"],
                )
                if key in seen:
                    stats["copies_dropped"] += 1
                    continue
                seen.add(key)
                docs.append(doc)
    docs.sort(key=lambda d: d["meta"]["ts"])
    stats["selected"] = len(docs)

    by_id: dict[str, Session] = {}
    for doc in docs:
        sid = _top(doc, "Session-Id")
        if sid not in by_id:
            by_id[sid] = Session(sid, _top(doc, "Origin-Host"), [])
        by_id[sid].requests.append(doc)

    sessions = []
    for s in by_id.values():
        if cfg.require_initial and _top(s.requests[0], "CC-Request-Type") != CC_REQUEST_INITIAL:
            stats["sessions_without_initial"] += 1
            continue
        sessions.append(s)
    if cfg.limit_sessions:
        sessions = sessions[: cfg.limit_sessions]
    if cfg.limit_requests:
        budget = cfg.limit_requests
        kept = []
        for s in sessions:
            if budget <= 0:
                break
            kept.append(Session(s.original_id, s.origin_host, s.requests[:budget]))
            budget -= len(kept[-1].requests)
        sessions = kept
    stats["sessions"] = len(sessions)
    stats["requests"] = sum(len(s.requests) for s in sessions)
    return sessions, stats


# ---- rewriting ---------------------------------------------------------


def _set(avps: list[dict], name: str, value) -> None:
    for a in avps:
        if a.get("name") == name:
            a.pop("raw_hex", None)
            a.pop("encoding", None)
            a["value"] = value
            return


_TEXT_TYPES = {"UTF8String", "DiameterIdentity", "DiameterURI", "OctetStringOrUTF8"}


def _map_numbers(avps: list[dict], mapping: dict[str, str]) -> None:
    """Replace mapped numbers in text values (e.g. Subscription-Id-Data, tel: URIs).

    Binary values are skipped: they are hex in JSON, where a digit substitution
    would corrupt them.
    """
    for a in avps:
        if "children" in a:
            _map_numbers(a["children"], mapping)
        elif (
            isinstance(a.get("value"), str)
            and a.get("type") in _TEXT_TYPES
            and a.get("encoding") != "octets"
        ):
            for old, new in mapping.items():
                a["value"] = a["value"].replace(old, new)


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def rewrite(
    doc: dict,
    cfg: ReplayConfig,
    identity: Identity,
    session_id: str,
    learned_host: str | None = None,
) -> dict:
    """The request as it will be sent. Identifiers are assigned by the peer."""
    doc = copy.deepcopy(doc)
    avps = doc["avps"]
    _set(avps, "Session-Id", session_id)
    _set(avps, "Origin-Host", identity.origin_host)
    _set(avps, "Origin-Realm", identity.origin_realm)
    if cfg.destination_host == "learn" and learned_host:
        _set(avps, "Destination-Host", learned_host)
    elif cfg.destination_host in ("drop", "learn"):
        doc["avps"] = avps = [a for a in avps if a.get("name") != "Destination-Host"]
    elif cfg.destination_host != "keep":
        _set(avps, "Destination-Host", cfg.destination_host)
    if cfg.event_timestamp == "now":
        _set(avps, "Event-Timestamp", _now_iso())
    if cfg.msisdn_map:
        _map_numbers(avps, cfg.msisdn_map)
    doc["header"]["flags"]["retransmitted"] = False
    doc.pop("findings", None)
    return doc


def identity_for(session: Session, cfg: ReplayConfig) -> Identity:
    host = session.origin_host if cfg.origin_host == "keep" else cfg.origin_host
    realm = cfg.origin_realm or _top(session.requests[0], "Origin-Realm")
    return Identity(host, realm, cfg.host_ip, product_name=cfg.product_name)


# ---- sending -----------------------------------------------------------


class Link:
    """A connection to the target for one local identity, reopened when lost."""

    def __init__(self, cfg: ReplayConfig, dictionary: Dictionary, identity: Identity) -> None:
        self.cfg, self.dictionary, self.identity = cfg, dictionary, identity
        self._peer: Peer | None = None
        self._lock = asyncio.Lock()
        self.connects = 0

    async def peer(self) -> Peer:
        async with self._lock:
            if self._peer is not None and not self._peer.closed.is_set():
                return self._peer
            delay = 1.0
            for attempt in range(self.cfg.connect_retries + 1):
                try:
                    self._peer = await connect(
                        self.cfg.target_host,
                        self.cfg.target_port,
                        self.dictionary,
                        self.identity,
                        timeout=self.cfg.timeout,
                        local_host=self.cfg.local_host,
                        local_port=self.cfg.local_port,
                    )
                    self.connects += 1
                    return self._peer
                except (TimeoutError, OSError) as exc:
                    if attempt == self.cfg.connect_retries:
                        raise ConnectionError(
                            f"cannot connect as {self.identity.origin_host}: {exc}"
                        ) from exc
                    log.warning("connect failed (%s), retrying in %.0fs", exc, delay)
                    await asyncio.sleep(delay)
                    delay *= 2
            raise AssertionError("unreachable: the last attempt returns or raises")

    async def close(self) -> None:
        if self._peer is not None:
            await self._peer.close()


def _percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    values = sorted(values)
    return values[min(len(values) - 1, round(p / 100 * (len(values) - 1)))]


async def replay(
    sessions: list[Session], cfg: ReplayConfig, dictionary: Dictionary, outdir: str | Path
) -> dict:
    """Send the sessions and write results.jsonl, answers.jsonl and summary.json."""
    if cfg.local_port:
        hosts = {identity_for(s, cfg).origin_host for s in sessions}
        if len(hosts) > 1:
            raise ValueError(
                f"local_port {cfg.local_port} allows one connection, but the sessions need "
                f"{len(hosts)} ({', '.join(sorted(hosts))}); set origin_host to one of them"
            )

    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    run_tag = int(time.time())
    links: dict[str, Link] = {}
    results: list[dict] = []
    # kept open for the whole run; closed in the finally block below
    answers_out = open(outdir / "answers.jsonl", "w", encoding="utf-8")  # noqa: SIM115, ASYNC230

    all_requests = sorted((doc["meta"]["ts"], id(doc)) for s in sessions for doc in s.requests)
    order = {key: i for i, (_, key) in enumerate(all_requests)}
    t0 = all_requests[0][0] if all_requests else 0.0

    def offset(doc: dict) -> float:
        if cfg.pacing == "original":
            return (doc["meta"]["ts"] - t0) / cfg.speed
        if cfg.pacing == "rate":
            return order[id(doc)] / cfg.rate
        return 0.0

    loop = asyncio.get_running_loop()
    start = loop.time()
    limit = asyncio.Semaphore(cfg.max_sessions) if cfg.max_sessions else None

    async def run_session(index: int, session: Session) -> None:
        identity = identity_for(session, cfg)
        link = links.setdefault(identity.origin_host, Link(cfg, dictionary, identity))
        new_id = f"{identity.origin_host};{run_tag};{index}"
        failed = None
        learned_host = None
        for doc in session.requests:
            row = {
                "seq": doc["meta"]["seq"],
                "original_session_id": session.original_id,
                "session_id": new_id,
                "cc_request_type": _top(doc, "CC-Request-Type"),
                "cc_request_number": _top(doc, "CC-Request-Number"),
            }
            results.append(row)
            if failed:
                row["error"] = f"skipped: {failed}"
                continue
            delay = start + offset(doc) - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            msg = dict_to_message(rewrite(doc, cfg, identity, new_id, learned_host), dictionary)
            sent = loop.time()
            row["sent_at"] = round(sent - start, 6)
            try:
                peer = await link.peer()
                ans = await peer.request(msg, cfg.timeout)
            except TimeoutError:
                row["error"] = "timeout"
            except ConnectionError as exc:
                row["error"] = f"connection: {exc}"
            else:
                row["latency_ms"] = round((loop.time() - sent) * 1000, 3)
                row["result_code"] = result_code(ans, dictionary)
                learned_host = value(ans, dictionary, "Origin-Host") or learned_host
                row["hop_by_hop"] = msg.hop_by_hop
                doc_out = message_to_dict(
                    ans,
                    dictionary,
                    {
                        "seq": doc["meta"]["seq"],
                        "session_id": new_id,
                        "ts": time.time(),
                    },
                )
                answers_out.write(json.dumps(doc_out, ensure_ascii=False) + "\n")
                if row["result_code"] not in cfg.success_codes:
                    row["error"] = f"Result-Code {row['result_code']}"
            if "error" in row:
                failed = f"request seq {row['seq']} failed ({row['error']})"

    async def guarded(index: int, session: Session) -> None:
        if limit is None:
            await run_session(index, session)
        else:
            async with limit:
                await run_session(index, session)

    try:
        await asyncio.gather(*(guarded(i, s) for i, s in enumerate(sessions)))
    finally:
        await asyncio.gather(*(link.close() for link in links.values()))
        answers_out.close()

    results.sort(key=lambda r: r["seq"])
    with open(outdir / "results.jsonl", "w", encoding="utf-8") as f:  # noqa: ASYNC230 (once, at the end)
        for row in results:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    latencies = [r["latency_ms"] for r in results if "latency_ms" in r]
    codes: dict[str, int] = {}
    for r in results:
        if "result_code" in r:
            codes[str(r["result_code"])] = codes.get(str(r["result_code"]), 0) + 1
    summary = {
        "sessions": len(sessions),
        "requests": len(results),
        "answered": len(latencies),
        "succeeded": sum(1 for r in results if "latency_ms" in r and "error" not in r),
        "timeouts": sum(1 for r in results if r.get("error") == "timeout"),
        "connection_errors": sum(1 for r in results if r.get("error", "").startswith("conn")),
        "skipped": sum(1 for r in results if r.get("error", "").startswith("skipped")),
        "by_result_code": codes,
        "latency_ms": {
            p: _percentile(latencies, q)
            for p, q in (("p50", 50), ("p95", 95), ("p99", 99), ("max", 100))
        },
        "duration_s": round(loop.time() - start, 3),
        "connections": {host: link.connects for host, link in links.items()},
    }
    summary["failed"] = summary["requests"] - summary["succeeded"]
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
