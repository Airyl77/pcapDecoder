import asyncio
import json
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
from fake_ocs import FakeOcs, write_pcap
from tshark_pdml import tshark_env

from diamemu.client import ReplayConfig, replay, select_sessions
from diamemu.decode import decode_pcap
from diamemu.dictionary import Dictionary, default_dictionary_path
from diamemu.messages import avp, build, value
from diamemu.peer import CapabilitiesError, Identity, connect

VOO = Path(__file__).resolve().parents[1] / "pcap samples" / "20251201_trace_VOICE_VOO.pcap"
OPERATOR: dict[str, Any] = {"origin_hosts": ["*.rhino.osg"], "destination_realm": "ipbb.prod.be"}


@pytest.fixture(scope="module")
def dictionary():
    return Dictionary.load()


@pytest.fixture(scope="module")
def voo_messages(dictionary, tmp_path_factory):
    if not VOO.exists():
        pytest.skip("VOICE_VOO sample not available")
    out = tmp_path_factory.mktemp("voo")
    decode_pcap(VOO, out, dictionary, ports={3868, 3869, 3875})
    return out / "messages.jsonl"


def run(coro):
    return asyncio.run(coro)


async def with_ocs(dictionary, body, **ocs_args):
    ocs = FakeOcs(dictionary, **ocs_args)
    port = await ocs.start()
    try:
        return await body(ocs, port)
    finally:
        await ocs.stop()


# ---- synthetic sessions -------------------------------------------------


def ccr(
    session,
    req_type,
    number,
    ts,
    host="a.rhino.osg",
    hbh=None,
    realm="ipbb.prod.be",
    dest_host=None,
):
    def leaf(name, v):
        return {"name": name, "value": v}

    return {
        "meta": {"seq": int(ts * 100) + number, "ts": ts},
        "header": {
            "flags": {"request": True, "proxiable": True, "retransmitted": True},
            "command_code": 272,
            "application_id": 4,
            "hop_by_hop": hbh if hbh is not None else int(ts * 100) + number,
            "end_to_end": number,
        },
        "avps": [
            leaf("Session-Id", session),
            leaf("Origin-Host", host),
            leaf("Origin-Realm", "osg.orange.be"),
            leaf("Destination-Realm", realm),
            leaf("Auth-Application-Id", 4),
            leaf("Service-Context-Id", "voice.prod@3gpp.org"),
            leaf("CC-Request-Type", req_type),
            leaf("CC-Request-Number", number),
            *([leaf("Destination-Host", dest_host)] if dest_host else []),
            leaf("Event-Timestamp", "2025-12-01T12:00:00Z"),
        ],
    }


def write_docs(path, docs):
    path.write_text("".join(json.dumps(d) + "\n" for d in docs), encoding="utf-8")
    return str(path)


def config(inputs, port, **kw):
    return ReplayConfig(target_port=port, inputs=inputs, **{**OPERATOR, **kw})


def test_selection_drops_capture_copies_other_legs_and_partial_sessions(tmp_path):
    docs = [
        ccr("s1", 1, 0, 0.0, hbh=7),
        ccr("s1", 1, 0, 0.0, hbh=7),  # the same request seen at a second tap point
        ccr("s1", 2, 1, 1.0),
        ccr("s2", 2, 5, 0.5),  # capture began mid-session
        ccr("s3", 1, 0, 0.2, host="VOICE.drftit1.ipbb.prod.be", realm="ocs.example"),
    ]
    sessions, stats = select_sessions(config([write_docs(tmp_path / "m.jsonl", docs)], 0))
    assert [s.original_id for s in sessions] == ["s1"]
    assert [d["meta"]["ts"] for d in sessions[0].requests] == [0.0, 1.0]
    assert stats["copies_dropped"] == 1
    assert stats["sessions_without_initial"] == 1


def test_capabilities_exchange(dictionary):
    async def body(ocs, port):
        peer = await connect("127.0.0.1", port, dictionary, Identity("me.rhino.osg", "osg"))
        assert peer.remote_host == "ocs.test"
        dwr = build(
            dictionary,
            "Device-Watchdog",
            0,
            [avp("Origin-Host", "me.rhino.osg"), avp("Origin-Realm", "osg")],
            request=True,
        )
        dwa = await peer.request(dwr, 2)
        assert value(dwa, dictionary, "Result-Code") == 2001
        await peer.close()
        await asyncio.sleep(0.05)
        assert ocs.peers[0].remote_host == "me.rhino.osg"
        assert ocs.peers[0].closed.is_set()

    run(with_ocs(dictionary, body))


def test_capabilities_exchange_without_common_application_fails(dictionary):
    async def body(ocs, port):
        ident = Identity("me", "osg", auth_application_ids=[16777238])
        with pytest.raises(CapabilitiesError, match="5010"):
            await connect("127.0.0.1", port, dictionary, ident)

    run(with_ocs(dictionary, body))


def test_session_ids_are_rewritten_consistently(dictionary, tmp_path):
    docs = [
        ccr("s1", 1, 0, 0.0),
        ccr("s2", 1, 0, 0.1),
        ccr("s1", 2, 1, 0.2),
        ccr("s1", 3, 2, 0.3),
        ccr("s2", 3, 1, 0.4),
    ]
    path = write_docs(tmp_path / "m.jsonl", docs)

    async def body(ocs, port):
        cfg = config([path], port, pacing="asap")
        summary = await replay(select_sessions(cfg)[0], cfg, dictionary, tmp_path / "out")
        return summary, ocs.received

    summary, received = run(with_ocs(dictionary, body))
    assert summary["succeeded"] == 5 and summary["failed"] == 0
    by_session = defaultdict(list)
    for _, msg in received:
        sid = value(msg, dictionary, "Session-Id")
        by_session[sid].append(value(msg, dictionary, "CC-Request-Number"))
        assert sid not in ("s1", "s2")
        assert not msg.flags & 0x10  # T bit cleared
        assert value(msg, dictionary, "Event-Timestamp") != "2025-12-01T12:00:00Z"
    assert sorted(by_session.values()) == [[0, 1], [0, 1, 2]]


def test_original_pacing_is_scaled_by_speed(dictionary, tmp_path):
    docs = [ccr("s1", 1, 0, 100.0), ccr("s1", 2, 1, 102.0), ccr("s2", 1, 0, 103.0)]
    path = write_docs(tmp_path / "m.jsonl", docs)

    async def body(ocs, port):
        cfg = config([path], port, pacing="original", speed=10)
        return await replay(select_sessions(cfg)[0], cfg, dictionary, tmp_path / "out")

    run(with_ocs(dictionary, body))
    rows = [
        json.loads(line) for line in (tmp_path / "out" / "results.jsonl").read_text().splitlines()
    ]
    sent = sorted(r["sent_at"] for r in rows)
    assert sent[0] == pytest.approx(0.0, abs=0.05)
    assert sent[1] == pytest.approx(0.2, abs=0.05)
    assert sent[2] == pytest.approx(0.3, abs=0.05)


def test_unanswered_request_times_out_and_skips_rest_of_session(dictionary, tmp_path):
    docs = [ccr("s1", 1, 0, 0.0), ccr("s1", 2, 1, 0.1), ccr("s1", 3, 2, 0.2)]
    path = write_docs(tmp_path / "m.jsonl", docs)

    async def body(ocs, port):
        cfg = config([path], port, pacing="asap", timeout=0.3)
        return await replay(select_sessions(cfg)[0], cfg, dictionary, tmp_path / "out")

    summary = run(with_ocs(dictionary, body, silent_for={2}))
    assert (summary["succeeded"], summary["timeouts"], summary["skipped"]) == (1, 1, 1)


def test_unreachable_target_is_reported(dictionary, tmp_path):
    path = write_docs(tmp_path / "m.jsonl", [ccr("s1", 1, 0, 0.0)])
    cfg = config([path], 1, pacing="asap", connect_retries=0, timeout=0.5)
    summary = run(replay(select_sessions(cfg)[0], cfg, dictionary, tmp_path / "out"))
    assert summary["connection_errors"] == 1 and summary["failed"] == 1


def test_replay_voice_voo_operator_leg(dictionary, voo_messages, tmp_path):
    async def body(ocs, port):
        cfg = config([str(voo_messages)], port, pacing="asap", limit_sessions=60)
        sessions, _ = select_sessions(cfg)
        summary = await replay(sessions, cfg, dictionary, tmp_path / "out")
        return sessions, summary, ocs

    sessions, summary, ocs = run(with_ocs(dictionary, body))
    expected = sum(len(s.requests) for s in sessions)
    assert summary["requests"] == expected == len(ocs.received)
    assert summary["succeeded"] == expected

    # One connection per original rhino host, each speaking only for itself.
    assert sorted(p.remote_host for p in ocs.peers) == sorted(summary["connections"])
    for host, msg in ocs.received:
        assert value(msg, dictionary, "Origin-Host") == host
        assert value(msg, dictionary, "Destination-Realm") == "ipbb.prod.be"

    # Each session arrives complete and in order.
    numbers = defaultdict(list)
    for _, msg in ocs.received:
        numbers[value(msg, dictionary, "Session-Id")].append(
            value(msg, dictionary, "CC-Request-Number")
        )
    assert len(numbers) == len(sessions)

    def request_numbers(session):
        return [
            a["value"]
            for d in session.requests
            for a in d["avps"]
            if a.get("name") == "CC-Request-Number"
        ]

    assert sorted(numbers.values()) == sorted(request_numbers(s) for s in sessions)


@pytest.mark.tshark
@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_sent_messages_are_valid_for_tshark(dictionary, voo_messages, tmp_path):
    async def body(ocs, port):
        cfg = config([str(voo_messages)], port, pacing="asap", limit_sessions=30)
        summary = await replay(select_sessions(cfg)[0], cfg, dictionary, tmp_path / "out")
        return summary, [m for _, m in ocs.received]

    summary, sent = run(with_ocs(dictionary, body))
    pcap = tmp_path / "sent.pcap"
    write_pcap(pcap, sent)
    with tshark_env(default_dictionary_path().parent) as env:
        out = subprocess.run(
            [
                "tshark",
                "-r",
                str(pcap),
                "-o",
                "tcp.analyze_sequence_numbers:FALSE",
                "-T",
                "fields",
                "-e",
                "diameter.cmd.code",
                "-e",
                "_ws.expert.message",
                "-e",
                "_ws.malformed",
            ],
            capture_output=True,
            text=True,
            check=True,
            env=env,
        ).stdout.splitlines()
    assert len(out) == len(sent) == summary["requests"]
    assert all(line.split("\t")[0] == "272" for line in out)
    problems = [line for line in out if any(line.split("\t")[1:])]
    assert problems == []


def free_port():
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_fixed_source_port_survives_quick_reconnect(dictionary):
    local = free_port()

    async def body(ocs, port):
        for _ in range(2):  # the second connect reuses the port straight away
            peer = await connect(
                "127.0.0.1", port, dictionary, Identity("me.rhino.osg", "osg"), local_port=local
            )
            await peer.close()
        return [p.writer.get_extra_info("peername")[1] for p in ocs.peers]

    assert run(with_ocs(dictionary, body)) == [local, local]


def test_cer_host_ip_is_the_connection_address(dictionary):
    seen = []

    async def main():
        ocs = FakeOcs(dictionary)
        from diamemu.peer import serve

        def on_connect(peer):
            answer_cer = peer._answer_cer
            peer._answer_cer = lambda cer: (
                seen.append(value(cer, dictionary, "Host-IP-Address")),
                answer_cer(cer),
            )[1]
            ocs.peers.append(peer)

        ocs.server = await serve(
            "127.0.0.1", 0, dictionary, ocs.identity, ocs.handle, on_connect=on_connect
        )
        peer = await connect(
            "127.0.0.1", ocs.server.sockets[0].getsockname()[1], dictionary, Identity("me", "osg")
        )
        await peer.close()
        await ocs.stop()

    run(main())
    assert seen == ["127.0.0.1"]


def test_fixed_source_port_refuses_several_identities(dictionary, tmp_path):
    docs = [ccr("s1", 1, 0, 0.0, host="a.rhino.osg"), ccr("s2", 1, 0, 0.1, host="b.rhino.osg")]
    path = write_docs(tmp_path / "m.jsonl", docs)
    cfg = config([path], 1, local_port=3869)
    with pytest.raises(ValueError, match="one connection"):
        run(replay(select_sessions(cfg)[0], cfg, dictionary, tmp_path / "out"))


def test_destination_host_is_learned_from_the_answering_node(dictionary, tmp_path):
    # As captured: the INITIAL is realm-routed; later requests name the node that
    # answered, here a node of the original cluster that the lab doesn't have.
    docs = [
        ccr("s1", 1, 0, 0.0),
        ccr("s1", 2, 1, 0.1, dest_host="VOICE.drftit1.ipbb.prod.be"),
        ccr("s1", 3, 2, 0.2, dest_host="VOICE.drftit1.ipbb.prod.be"),
    ]
    path = write_docs(tmp_path / "m.jsonl", docs)

    async def body(ocs, port):
        cfg = config([path], port, pacing="asap")
        await replay(select_sessions(cfg)[0], cfg, dictionary, tmp_path / "out")
        return [value(m, dictionary, "Destination-Host") for _, m in ocs.received]

    ocs_identity = Identity("VOICE-OBE.drfbor1.ipbb.prod.be", "ipbb.prod.be")
    assert run(with_ocs(dictionary, body, identity=ocs_identity)) == [
        None,
        "VOICE-OBE.drfbor1.ipbb.prod.be",
        "VOICE-OBE.drfbor1.ipbb.prod.be",
    ]


def test_limit_requests_cuts_sessions_short(tmp_path):
    docs = [ccr("s1", 1, 0, 0.0), ccr("s1", 2, 1, 0.2), ccr("s2", 1, 0, 0.1)]
    cfg = config([write_docs(tmp_path / "m.jsonl", docs)], 0, limit_requests=1)
    sessions, _stats = select_sessions(cfg)
    assert [(s.original_id, len(s.requests)) for s in sessions] == [("s1", 1)]


def test_msisdn_map_rewrites_text_avps_only():
    from diamemu.client.replay import rewrite

    doc = ccr("s1", 1, 0, 0.0)
    doc["avps"] += [
        {
            "name": "Subscription-Id",
            "children": [
                {"name": "Subscription-Id-Type", "type": "Enumerated", "value": 0},
                {"name": "Subscription-Id-Data", "type": "UTF8String", "value": "32471679969"},
            ],
        },
        {"name": "Calling-Party-Address", "type": "UTF8String", "value": "tel:+32471679969"},
        {"name": "Called-Party-Address", "type": "UTF8String", "value": "tel:+32C4700478446579"},
        {"name": "User-Equipment-Info-Value", "type": "OctetString", "value": "3247167996900"},
    ]
    cfg = ReplayConfig(msisdn_map={"32471679969": "32466013468"})
    out = {a["name"]: a for a in rewrite(doc, cfg, Identity("me", "osg"), "new")["avps"]}
    assert out["Subscription-Id"]["children"][1]["value"] == "32466013468"
    assert out["Calling-Party-Address"]["value"] == "tel:+32466013468"
    assert out["Called-Party-Address"]["value"] == "tel:+32C4700478446579"
    assert out["User-Equipment-Info-Value"]["value"] == "3247167996900"  # binary: untouched
