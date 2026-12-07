"""Command line entry point."""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from .decode import decode_pcap
from .dictionary import Dictionary
from .pcap.extract import DEFAULT_PORTS


def _print_report(r: dict) -> None:
    print(f"{r['input']}: {r['messages']} messages, {r['pairs']} request/answer pairs")
    for name, count in r["by_command"].items():
        print(f"  {count:6d}  {name}")
    print(
        f"  unanswered requests: {r['unanswered_requests']}, "
        f"unmatched answers: {r['unmatched_answers']}"
    )
    print(f"  byte round-trip failures: {len(r['roundtrip_failures'])}")
    if r["findings_by_kind"]:
        print("  findings: " + ", ".join(f"{k}={v}" for k, v in r["findings_by_kind"].items()))
    t = r["transport"]
    print(
        f"  packets={t['packets']} ip_fragments_skipped={t['ip_fragments_skipped']} "
        f"truncated={t['truncated_packets']}"
    )
    print(
        f"  tcp: segments={t['tcp_segments']} duplicates={t['tcp_duplicates']} "
        f"salvaged={t['tcp_salvaged']} incomplete={t['tcp_incomplete_messages']} "
        f"unused_bytes={t['tcp_bytes_unused']} "
        f"non_diameter_flows={t['tcp_non_diameter_flows']}"
    )
    print(
        f"  sctp: chunks={t['sctp_data_chunks']} duplicates={t['sctp_duplicates']} "
        f"other_ppid={t['sctp_other_ppid']} invalid={t['sctp_invalid']} "
        f"incomplete={t['sctp_incomplete']}"
    )


def _cmd_decode(args: argparse.Namespace) -> int:
    dictionary = Dictionary.load(args.dictionary)
    if dictionary.missing_files:
        print(f"warning: dictionary files missing: {dictionary.missing_files}", file=sys.stderr)
    ports = set(DEFAULT_PORTS) | set(args.port or ())
    for pcap in args.pcap:
        outdir = Path(args.output) / Path(pcap).stem
        report = decode_pcap(pcap, outdir, dictionary, ports, split=args.split)
        _print_report(report)
        print(f"  written to {outdir}")
    return 0


def _cmd_split(args: argparse.Namespace) -> int:
    import tempfile

    from .split import split_by_subscriber

    with tempfile.TemporaryDirectory(prefix="diamemu-split-") as tmp:
        inputs = []
        for path in args.input:
            if Path(path).suffix.lower() in (".pcap", ".pcapng", ".cap"):
                dictionary = Dictionary.load(args.dictionary)
                ports = set(DEFAULT_PORTS) | set(args.port or ())
                decoded = Path(tmp) / Path(path).stem
                report = decode_pcap(path, decoded, dictionary, ports)
                print(f"decoded {path}: {report['messages']} messages")
                inputs.append(decoded / "messages.jsonl")
            else:
                inputs.append(Path(path))
        s = split_by_subscriber(inputs, args.output, args.mediation_realm, args.msisdn)
    print(
        f"{s['messages']} messages ({s['copies_dropped']} capture copies dropped, "
        f"{s['without_session']} without Session-Id) -> {s['sessions']} sessions, "
        f"{s['subscribers']} subscribers"
    )
    print(f"written to {args.output}/<subscriber>/input.jsonl, output.jsonl and index.json")
    if args.msisdn and s["subscribers"] < len(set(args.msisdn)):
        print("warning: some requested subscribers were not found", file=sys.stderr)
        return 1
    return 0


def _cmd_template(args: argparse.Namespace) -> int:
    import json
    import os
    import tempfile

    from .server import Ocs, OcsConfig
    from .server.ocs import DEFAULT_TEMPLATES
    from .server.templates import build_templates

    base = None if args.no_base else (args.base or DEFAULT_TEMPLATES)
    content, report = build_templates(args.input, base, args.mediation_realm, args.msisdn)
    recorded = [k for k, v in report["by_request_type"].items() if v["recorded"]]
    if not recorded:
        print("error: no OCS answers found in the input", file=sys.stderr)
        return 1
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    # write to a temporary file, check it the way the emulator does, then move it in place
    fd, tmp = tempfile.mkstemp(dir=out.parent, prefix=".template-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(content, f, indent=1)
        f.write("\n")
    try:
        Ocs(OcsConfig(templates=tmp), Dictionary.load(args.dictionary), echo=lambda *_: None)
    except Exception as exc:
        os.unlink(tmp)
        print(f"error: generated templates don't encode: {exc}", file=sys.stderr)
        return 1
    os.replace(tmp, out)
    print(f"{report['answers']} OCS answers found")
    for rtype, info in report["by_request_type"].items():
        used = info["used"]
        if isinstance(used, dict):
            where = (
                f"subscriber {used['subscriber']}, {used['capture']} frame {used['frame']}, "
                f"Result-Code {used['result_code']}"
            )
        else:
            where = used
        print(f"  CC-Request-Type {rtype}: {info['recorded']} recorded; using {where}")
    print(f"written to {out}")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    from .client import load_config, replay, select_sessions

    host, port = ([*args.target.rsplit(":", 1), None])[:2] if args.target else (None, None)
    pacing = "asap" if args.asap else "rate" if args.rate else None
    msisdn_map = dict(m.split("=", 1) for m in args.msisdn) if args.msisdn else None
    cfg = load_config(
        args.config,
        target_host=host,
        target_port=int(port) if port else None,
        inputs=args.input or None,
        pacing=pacing,
        speed=args.speed,
        rate=args.rate,
        limit_sessions=args.limit_sessions,
        limit_requests=args.limit_requests,
        timeout=args.timeout,
        max_sessions=args.max_sessions,
        msisdn_map=msisdn_map,
    )
    if not cfg.inputs:
        print("error: no input given (config 'inputs' or --input)", file=sys.stderr)
        return 2
    dictionary = Dictionary.load(args.dictionary)
    sessions, stats = select_sessions(cfg)
    first = min((s.requests[0]["meta"]["ts"] for s in sessions), default=0)
    last = max((s.requests[-1]["meta"]["ts"] for s in sessions), default=0)
    print(
        f"selected {stats['requests']} requests in {stats['sessions']} sessions "
        f"(dropped {stats['copies_dropped']} capture copies, "
        f"{stats['sessions_without_initial']} sessions without INITIAL); "
        f"original span {last - first:.0f}s, pacing={cfg.pacing}"
    )
    from .client.replay import identity_for

    hosts = sorted({identity_for(s, cfg).origin_host for s in sessions})
    src = f"source port {cfg.local_port}" if cfg.local_port else "any source port"
    print(
        f"will connect to {cfg.target_host}:{cfg.target_port} from {src} as: "
        f"{', '.join(hosts)}; Destination-Host mode: {cfg.destination_host}"
    )
    if args.dry_run:
        return 0

    import asyncio

    summary = asyncio.run(replay(sessions, cfg, dictionary, args.output))
    lat = summary["latency_ms"]
    print(
        f"sent {summary['requests'] - summary['skipped']}/{summary['requests']} requests in "
        f"{summary['duration_s']}s: {summary['succeeded']} ok, {summary['failed']} failed "
        f"({summary['timeouts']} timeouts, {summary['connection_errors']} connection errors, "
        f"{summary['skipped']} skipped after a failure in their session)"
    )
    print(f"result codes: {summary['by_result_code']}")
    print(f"latency ms: p50={lat['p50']} p95={lat['p95']} p99={lat['p99']} max={lat['max']}")
    print(f"written to {args.output}")
    return 1 if summary["failed"] else 0


def _cmd_probe(args: argparse.Namespace) -> int:
    """Handshake only: CER/CEA, one DWR/DWA, DPR/DPA. Sends no application traffic."""
    import asyncio

    from .client import load_config
    from .messages import avp, build, result_code, value
    from .peer import Identity, connect

    host, port = ([*args.target.rsplit(":", 1), None])[:2] if args.target else (None, None)
    cfg = load_config(args.config, target_host=host, target_port=int(port) if port else None)
    origin = args.origin_host or cfg.origin_host
    if origin == "keep":
        print("error: give --origin-host (config origin_host is 'keep')", file=sys.stderr)
        return 2
    realm = args.origin_realm or cfg.origin_realm or origin.split(".", 1)[1]
    identity = Identity(origin, realm, cfg.host_ip, product_name=cfg.product_name)
    dictionary = Dictionary.load(args.dictionary)

    async def probe() -> int:
        src = f"{cfg.local_host or '*'}:{cfg.local_port or 'any'}"
        print(f"connecting {src} -> {cfg.target_host}:{cfg.target_port} as {origin} ({realm})")
        try:
            peer = await connect(
                cfg.target_host,
                cfg.target_port,
                dictionary,
                identity,
                timeout=cfg.timeout,
                local_host=cfg.local_host,
                local_port=cfg.local_port,
            )
        except Exception as exc:  # report every failure mode plainly
            print(f"FAILED: {type(exc).__name__}: {exc}")
            return 1
        local = peer.writer.get_extra_info("sockname")
        cea = peer.cea
        assert cea is not None  # connect() returns only after a successful CEA
        auth_app = dictionary.require("Auth-Application-Id").code
        apps = [int.from_bytes(a.data, "big") for a in cea.avps if a.code == auth_app]
        print(f"connected from {local[0]}:{local[1]}")
        print(
            f"CEA Result-Code {result_code(cea, dictionary)} from "
            f"{value(cea, dictionary, 'Origin-Host')} ({value(cea, dictionary, 'Origin-Realm')})"
            f", product {value(cea, dictionary, 'Product-Name')!r}, "
            f"vendor {value(cea, dictionary, 'Vendor-Id')}, auth applications {apps}"
        )
        dwr = build(
            dictionary,
            "Device-Watchdog",
            0,
            [avp("Origin-Host", origin), avp("Origin-Realm", realm)],
            request=True,
        )
        try:
            dwa = await peer.request(dwr, cfg.timeout)
            print(f"DWA Result-Code {result_code(dwa, dictionary)}")
        except Exception as exc:
            print(f"DWR failed: {type(exc).__name__}: {exc}")
            await peer.close()
            return 1
        await peer.close()
        print("disconnected (DPR)")
        return 0

    return asyncio.run(probe())


def _cmd_ocs(args: argparse.Namespace) -> int:
    """Run the OCS emulator until interrupted."""
    import asyncio
    import json
    import logging

    from .server import Ocs, load_ocs_config

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    host, port = ([*args.listen.rsplit(":", 1), None])[:2] if args.listen else (None, None)
    cfg = load_ocs_config(
        args.config,
        listen_host=host or None,
        listen_port=int(port) if port else None,
        origin_host=args.origin_host,
        origin_realm=args.origin_realm,
        result_code=args.result_code,
        connect=args.connect,
    )
    dictionary = Dictionary.load(args.dictionary)
    ocs = Ocs(cfg, dictionary, args.output)

    async def run() -> None:
        addr = await ocs.start()
        print(
            f"OCS emulator listening on {addr[0]}:{addr[1]} as {cfg.origin_host} "
            f"({cfg.origin_realm}); templates {cfg.templates} "
            f"({'reloaded on change' if cfg.reload_templates else 'fixed'}), "
            f"Result-Code {cfg.result_code}, "
            f"Event-Timestamp offset {cfg.event_timestamp_offset}s; "
            f"logging to {args.output}/messages.jsonl"
        )
        if cfg.connect:
            src = cfg.connect_local_port or "any"
            print(
                f"connecting out to {', '.join(cfg.connect)} from port {src}, "
                f"retry every {cfg.reconnect_interval:g}s"
            )
        try:
            await asyncio.Event().wait()
        finally:
            await ocs.stop()

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run())
    print("stopped; " + json.dumps(ocs.stats))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="diamemu")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("decode", help="decode pcap files into JSON")
    p.add_argument("pcap", nargs="+")
    p.add_argument("-o", "--output", default="out", help="output directory (default: out)")
    p.add_argument(
        "--port",
        type=int,
        action="append",
        help="extra TCP port to treat as Diameter (repeatable); 3868 is implied, "
        "other flows are still auto-detected",
    )
    p.add_argument("--dictionary", help="path to dictionary.xml")
    p.add_argument(
        "--split", action="store_true", help="also write one pretty-printed JSON file per message"
    )
    p.set_defaults(func=_cmd_decode)

    p = sub.add_parser("split", help="split decoded captures (or pcaps) per subscriber")
    p.add_argument("input", nargs="+", help="messages.jsonl from decode, or pcap files")
    p.add_argument(
        "-o", "--output", default="out/subscribers", help="output directory (default: %(default)s)"
    )
    p.add_argument(
        "--msisdn", action="append", help="only these subscribers (repeatable; default: all)"
    )
    p.add_argument(
        "--mediation-realm",
        default="ipbb.prod.be",
        help="Origin-Realm of the mediation app; its messages go to output.jsonl",
    )
    p.add_argument("--port", type=int, action="append", help="extra Diameter port for pcaps")
    p.add_argument("--dictionary", help="path to dictionary.xml")
    p.set_defaults(func=_cmd_split)

    p = sub.add_parser("template", help="build an OCS emulator template file from OCS answers")
    p.add_argument(
        "input",
        nargs="+",
        help="subscriber directory from split, or messages.jsonl / input.jsonl files",
    )
    p.add_argument("-o", "--output", required=True, help="template file to write")
    p.add_argument("--msisdn", action="append", help="only answers for these subscribers")
    p.add_argument(
        "--base",
        help="take request types without a recorded answer from this template file "
        "(default: configs/ocs_templates/voo.json)",
    )
    p.add_argument("--no-base", action="store_true", help="only recorded request types")
    p.add_argument(
        "--mediation-realm",
        default="ipbb.prod.be",
        help="Origin-Realm of the mediation app; answers from other realms are OCS answers",
    )
    p.add_argument("--dictionary", help="path to dictionary.xml")
    p.set_defaults(func=_cmd_template)

    p = sub.add_parser("replay", help="send decoded operator requests to a Diameter peer")
    p.add_argument("-c", "--config", help="JSON (or YAML) replay config")
    p.add_argument("--target", help="host:port of the system under test")
    p.add_argument("--input", action="append", help="messages.jsonl to replay (repeatable)")
    p.add_argument("-o", "--output", default="results", help="output directory")
    p.add_argument("--speed", type=float, help="speed-up factor for original pacing")
    p.add_argument("--rate", type=float, help="send at a fixed rate (requests/s)")
    p.add_argument("--asap", action="store_true", help="send as fast as answers allow")
    p.add_argument("--limit-sessions", type=int, help="replay only the first N sessions")
    p.add_argument("--limit-requests", type=int, help="send only the first N requests")
    p.add_argument("--max-sessions", type=int, help="limit concurrent sessions")
    p.add_argument("--timeout", type=float, help="seconds to wait for each answer")
    p.add_argument(
        "--msisdn",
        action="append",
        metavar="OLD=NEW",
        help="replace an MSISDN in all text AVPs (repeatable)",
    )
    p.add_argument("--dry-run", action="store_true", help="show the selection, send nothing")
    p.add_argument("--dictionary", help="path to dictionary.xml")
    p.set_defaults(func=_cmd_replay)

    p = sub.add_parser("probe", help="check a peer accepts us: CER, DWR, DPR, no traffic")
    p.add_argument("-c", "--config", help="replay config to take target and identity from")
    p.add_argument("--target", help="host:port")
    p.add_argument("--origin-host")
    p.add_argument("--origin-realm")
    p.add_argument("--dictionary", help="path to dictionary.xml")
    p.set_defaults(func=_cmd_probe)

    p = sub.add_parser("ocs", help="run the OCS emulator (answers CCRs from the mediation app)")
    p.add_argument("-c", "--config", help="JSON (or YAML) OCS config")
    p.add_argument("--listen", help="host:port to listen on (default 0.0.0.0:3870)")
    p.add_argument("--origin-host")
    p.add_argument("--origin-realm")
    p.add_argument("--result-code", type=int, help="Result-Code for every CCA (default 2001)")
    p.add_argument(
        "--connect",
        action="append",
        metavar="HOST:PORT",
        help="also connect out to this peer and answer its CCRs (repeatable)",
    )
    p.add_argument("-o", "--output", default="results/ocs", help="log directory")
    p.add_argument("--dictionary", help="path to dictionary.xml")
    p.set_defaults(func=_cmd_ocs)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
