"""OCS emulator: accepts the mediation app's connections and answers its CCRs.

Each CCA is built from a template for the request's CC-Request-Type (see
configs/ocs_templates/voo.json, taken from real OCS answers in the traces).
Template values may be placeholders, filled per request:
$session_id, $origin_host, $origin_realm, $cc_request_type, $cc_request_number,
$result_code and $now (current time + event_timestamp_offset seconds).
The template file is re-read when it changes, so answers can be edited while
the emulator runs. A file that doesn't load or doesn't encode is rejected and
the previous templates stay in use.
Every received and sent message is logged in the stage 1 JSON format, together
with any dictionary findings in the request.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import os
import time
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..codec import FLAG_ERROR, Message
from ..dictionary import Dictionary
from ..jsonio import dict_to_message, message_to_dict
from ..messages import (
    RESULT_COMMAND_UNSUPPORTED,
    RESULT_SUCCESS,
    RESULT_UNABLE_TO_COMPLY,
    answer_flags,
    avp,
    value,
)
from ..peer import Identity, Peer, connect, serve

CMD_CREDIT_CONTROL = 272
DEFAULT_TEMPLATES = Path(__file__).resolve().parents[3] / "configs" / "ocs_templates" / "voo.json"


@dataclass
class OcsConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 3870
    origin_host: str = "prod1.voice.voo.effortel.com"
    origin_realm: str = "voice.prod.voo.effortel.com"
    host_ip: str = "auto"
    product_name: str = "diamemu-ocs"
    vendor_id: int = 0
    templates: str = str(DEFAULT_TEMPLATES)  # CCA template per CC-Request-Type
    result_code: int = RESULT_SUCCESS  # fills $result_code
    event_timestamp_offset: int = 0  # seconds added to $now (the real OCS sends local time)
    # also open connections to these peers ("host:port") and answer CCRs on them
    connect: list[str] = field(default_factory=list)
    connect_local_port: int = 0  # fixed source port for outgoing connections (0 = any)
    reconnect_interval: float = 10.0  # seconds between attempts while a peer is down
    reload_templates: bool = True  # re-read the template file when it changes


def load_ocs_config(path: str | Path | None, **overrides) -> OcsConfig:
    data = {}
    if path:
        text = Path(path).read_text(encoding="utf-8")
        if str(path).endswith((".yaml", ".yml")):
            import yaml

            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text)
    known = {f.name for f in fields(OcsConfig)}
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"unknown OCS config keys: {sorted(unknown)}")
    data.update({k: v for k, v in overrides.items() if v is not None})
    return OcsConfig(**data)


def load_templates(path: str | Path) -> dict[int, list[dict]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {int(k): v["avps"] for k, v in data.items() if not k.startswith("_")}


class Ocs:
    def __init__(
        self, cfg: OcsConfig, dictionary: Dictionary, outdir: str | Path | None = None, echo=print
    ) -> None:
        self.cfg = cfg
        self.dictionary = dictionary
        self.identity = Identity(
            cfg.origin_host,
            cfg.origin_realm,
            cfg.host_ip,
            vendor_id=cfg.vendor_id,
            product_name=cfg.product_name,
        )
        self.echo = echo
        self._templates_mtime = _mtime(cfg.templates)
        self.templates = self._load_checked_templates()  # a bad file fails at startup
        self.peers: list[Peer] = []
        self.server: asyncio.Server | None = None
        self._dialers: list[asyncio.Task] = []
        self.stats: dict[str, Any] = {
            "connections": 0,
            "requests": 0,
            "answered": 0,
            "with_findings": 0,
            "by_request_type": {},
            "by_result_code": {},
        }
        self._log = None
        if outdir:
            Path(outdir).mkdir(parents=True, exist_ok=True)
            # lives as long as the server; closed in stop()
            self._log = open(Path(outdir) / "messages.jsonl", "a", encoding="utf-8")  # noqa: SIM115

    # ---- answering -----------------------------------------------------

    def build_answer(self, peer: Peer, req: Message) -> Message:
        if req.command_code != CMD_CREDIT_CONTROL:
            ans = peer.answer(req, RESULT_COMMAND_UNSUPPORTED)
            ans.flags |= FLAG_ERROR
            return ans
        rtype = value(req, self.dictionary, "CC-Request-Type")
        number = value(req, self.dictionary, "CC-Request-Number")
        template = self.templates.get(rtype)
        if template is None:
            return peer.answer(
                req,
                RESULT_UNABLE_TO_COMPLY,
                [
                    avp("Auth-Application-Id", 4),
                    avp("CC-Request-Type", rtype),
                    avp("CC-Request-Number", number),
                ],
            )
        fill = self._fill(value(req, self.dictionary, "Session-Id"), rtype, number)
        ans = self._render(template, fill, req.application_id)
        ans.flags = answer_flags(req)
        ans.hop_by_hop, ans.end_to_end = req.hop_by_hop, req.end_to_end
        return ans

    def _fill(self, session_id: str, rtype: int, number: int) -> dict[str, Any]:
        now = datetime.fromtimestamp(time.time() + self.cfg.event_timestamp_offset, UTC)
        return {
            "$session_id": session_id,
            "$origin_host": self.identity.origin_host,
            "$origin_realm": self.identity.origin_realm,
            "$cc_request_type": rtype,
            "$cc_request_number": number,
            "$result_code": self.cfg.result_code,
            "$now": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def _render(self, template: list[dict], fill: dict[str, Any], application_id: int) -> Message:
        doc = {
            "header": {
                "flags": {},
                "command_code": CMD_CREDIT_CONTROL,
                "application_id": application_id,
            },
            "avps": _substitute(copy.deepcopy(template), fill),
        }
        return dict_to_message(doc, self.dictionary)

    # ---- templates -----------------------------------------------------

    def _load_checked_templates(self) -> dict[int, list[dict]]:
        """Load the template file and encode each template once, so errors show up now."""
        templates = load_templates(self.cfg.templates)
        for rtype, template in templates.items():
            try:
                self._render(template, self._fill("check;1", rtype, 0), 4)
            except Exception as exc:
                raise ValueError(f"template {rtype}: {type(exc).__name__}: {exc}") from exc
        return templates

    def reload_templates_if_changed(self) -> None:
        mtime = _mtime(self.cfg.templates)
        if mtime is None or mtime == self._templates_mtime:
            return
        self._templates_mtime = mtime
        stamp = time.strftime("%H:%M:%S")
        try:
            self.templates = self._load_checked_templates()
        except Exception as exc:
            self.echo(f"{stamp} templates NOT reloaded, keeping the previous ones: {exc}")
            return
        types = ", ".join(str(t) for t in sorted(self.templates))
        self.echo(f"{stamp} templates reloaded from {self.cfg.templates} (request types {types})")

    # ---- handling ------------------------------------------------------

    async def handle(self, peer: Peer, req: Message) -> Message:
        if self.cfg.reload_templates:
            self.reload_templates_if_changed()
        rx = self._record("rx", peer, req)
        ans = self.build_answer(peer, req)
        self._record("tx", peer, ans)

        s = self.stats
        s["requests"] += 1
        s["answered"] += 1
        s["with_findings"] += bool(rx.get("findings"))
        rtype = value(req, self.dictionary, "CC-Request-Type")
        code = value(ans, self.dictionary, "Result-Code")
        s["by_request_type"][str(rtype)] = s["by_request_type"].get(str(rtype), 0) + 1
        s["by_result_code"][str(code)] = s["by_result_code"].get(str(code), 0) + 1

        findings = rx.get("findings", [])
        note = f"  findings: {', '.join(f['kind'] for f in findings)}" if findings else ""
        self.echo(
            f"{time.strftime('%H:%M:%S')} {peer.remote_host}: "
            f"{rx['header']['command_name'] or req.command_code} "
            f"type={rtype} num={value(req, self.dictionary, 'CC-Request-Number')} "
            f"session={value(req, self.dictionary, 'Session-Id')} -> {code}{note}"
        )
        return ans

    def _record(self, direction: str, peer: Peer, msg: Message) -> dict:
        addr = peer.writer.get_extra_info("peername")
        meta = {
            "direction": direction,
            "ts": time.time(),
            "peer": peer.remote_host,
            "peer_address": f"{addr[0]}:{addr[1]}" if addr else None,
        }
        doc = message_to_dict(msg, self.dictionary, meta)
        if self._log:
            self._log.write(json.dumps(doc) + "\n")
            self._log.flush()
        return doc

    # ---- lifecycle -----------------------------------------------------

    def _on_connect(self, peer: Peer, outgoing: bool = False) -> None:
        self.peers.append(peer)
        self.stats["connections"] += 1
        addr = peer.writer.get_extra_info("peername")
        if outgoing:
            self.echo(
                f"{time.strftime('%H:%M:%S')} connected to {addr[0]}:{addr[1]} ({peer.remote_host})"
            )
        else:
            self.echo(f"{time.strftime('%H:%M:%S')} connection from {addr[0]}:{addr[1]}")

        async def report_close() -> None:
            await peer.closed.wait()
            self.echo(f"{time.strftime('%H:%M:%S')} {peer.remote_host or addr[0]} disconnected")
            self.peers.remove(peer)

        asyncio.get_running_loop().create_task(report_close())

    async def start(self) -> tuple[str, int]:
        self.server = await serve(
            self.cfg.listen_host,
            self.cfg.listen_port,
            self.dictionary,
            self.identity,
            self.handle,
            on_connect=self._on_connect,
        )
        for target in self.cfg.connect:
            self._dialers.append(asyncio.create_task(self._dial(target)))
        return self.server.sockets[0].getsockname()[:2]

    async def _dial(self, target: str) -> None:
        """Keep one outgoing connection to target up, reconnecting after failures."""
        host, port = target.rsplit(":", 1)
        last_error = None
        while True:
            try:
                peer = await connect(
                    host,
                    int(port),
                    self.dictionary,
                    self.identity,
                    self.handle,
                    local_port=self.cfg.connect_local_port,
                )
            except Exception as exc:
                error = f"{type(exc).__name__}: {exc}"
                if error != last_error:  # don't repeat the same failure every interval
                    self.echo(f"{time.strftime('%H:%M:%S')} connect to {target} failed: {error}")
                last_error = error
            else:
                last_error = None
                self._on_connect(peer, outgoing=True)
                await peer.closed.wait()
            await asyncio.sleep(self.cfg.reconnect_interval)

    async def stop(self) -> None:
        for task in self._dialers:
            task.cancel()
        for task in self._dialers:
            with contextlib.suppress(asyncio.CancelledError):
                await task
        self._dialers.clear()
        for p in list(self.peers):
            await p.close()
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        if self._log:
            self._log.close()
            self._log = None


def _mtime(path: str | Path) -> int | None:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _substitute(avps: list[dict], fill: dict) -> list[dict]:
    for a in avps:
        if "children" in a:
            _substitute(a["children"], fill)
        elif isinstance(a.get("value"), str) and a["value"] in fill:
            a["value"] = fill[a["value"]]
    return avps
