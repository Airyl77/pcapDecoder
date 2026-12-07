import asyncio
import json
import time
from datetime import datetime

import pytest

from diamemu.codec import encode_message, parse_message
from diamemu.dictionary import Dictionary
from diamemu.messages import avp, build, find, value
from diamemu.peer import Identity, connect, serve
from diamemu.server import Ocs, OcsConfig, load_ocs_config

MEDIATION = Identity("VOICE-OBE.drfbor1.ipbb.prod.be", "ipbb.prod.be")


@pytest.fixture(scope="module")
def dictionary():
    return Dictionary.load()


def ccr(dictionary, request_type=1, number=0):
    return build(
        dictionary,
        272,
        4,
        [
            avp("Session-Id", "mul-rhino1-prod.rhino.osg;1;0"),
            avp("Origin-Host", MEDIATION.origin_host),
            avp("Origin-Realm", MEDIATION.origin_realm),
            avp("Destination-Realm", "voice.prod.voo.effortel.com"),
            avp("Destination-Host", "prod1.voice.voo.effortel.com"),
            avp("Auth-Application-Id", 4),
            avp("Service-Context-Id", "32260@3gpp.org"),
            avp("CC-Request-Type", request_type),
            avp("CC-Request-Number", number),
            avp("Route-Record", "relay.example"),
            avp(
                "Subscription-Id",
                children=[
                    avp("Subscription-Id-Type", 0),
                    avp("Subscription-Id-Data", "32466013468"),
                ],
            ),
            avp(
                "Multiple-Services-Credit-Control",
                children=[
                    avp("Requested-Service-Unit", children=[avp("CC-Time", 0)]),
                    avp("Rating-Group", 100),
                ],
            ),
        ],
        request=True,
        proxiable=True,
    )


async def exchange(dictionary, tmp_path, requests, cfg=None):
    ocs = Ocs(
        cfg or OcsConfig(listen_host="127.0.0.1", listen_port=0),
        dictionary,
        tmp_path,
        echo=lambda *_: None,
    )
    _, port = await ocs.start()
    try:
        peer = await connect("127.0.0.1", port, dictionary, MEDIATION)
        answers = [await peer.request(r, 2) for r in requests]
        await peer.close()
        return ocs, answers
    finally:
        await ocs.stop()


def names(msg, dictionary):
    return [dictionary.avp(a.code, a.vendor_id or 0).name for a in msg.avps]


INITIAL_LAYOUT = [
    "Session-Id",
    "Result-Code",
    "Origin-Host",
    "Origin-Realm",
    "Auth-Application-Id",
    "CC-Request-Type",
    "CC-Request-Number",
    "CC-Session-Failover",
    "Event-Timestamp",
    "Multiple-Services-Credit-Control",
    "Credit-Control-Failure-Handling",
    "Validity-Time",
    "Prefered-Language",
]
TERMINATE_LAYOUT = [
    "Session-Id",
    "Result-Code",
    "Origin-Host",
    "Origin-Realm",
    "Auth-Application-Id",
    "CC-Request-Type",
    "CC-Request-Number",
    "CC-Session-Failover",
    "Event-Timestamp",
    "Credit-Control-Failure-Handling",
]


def granted_time(ans, dictionary):
    mscc = find(ans, dictionary, "Multiple-Services-Credit-Control")
    assert mscc is not None and mscc.children is not None
    gsu = find(mscc.children, dictionary, "Granted-Service-Unit")
    assert gsu is not None and gsu.children is not None
    return value(gsu.children, dictionary, "CC-Time")


def test_answers_follow_the_trace_layout_per_request_type(dictionary, tmp_path):
    reqs = [ccr(dictionary, 1, 0), ccr(dictionary, 2, 1), ccr(dictionary, 3, 2)]
    _, (ini, upd, term) = asyncio.run(exchange(dictionary, tmp_path, reqs))

    assert names(ini, dictionary) == INITIAL_LAYOUT
    assert names(upd, dictionary) == INITIAL_LAYOUT
    assert names(term, dictionary) == TERMINATE_LAYOUT
    assert (granted_time(ini, dictionary), granted_time(upd, dictionary)) == (1, 300)
    for ans, req in zip((ini, upd, term), reqs, strict=True):
        assert not ans.is_request and ans.flags & 0x40  # P kept, R cleared
        assert (ans.hop_by_hop, ans.end_to_end) == (req.hop_by_hop, req.end_to_end)
        assert value(ans, dictionary, "Session-Id") == "mul-rhino1-prod.rhino.osg;1;0"
        assert value(ans, dictionary, "Result-Code") == 2001
        assert value(ans, dictionary, "Origin-Host") == "prod1.voice.voo.effortel.com"
        assert value(ans, dictionary, "Origin-Realm") == "voice.prod.voo.effortel.com"
        assert value(ans, dictionary, "CC-Request-Type") == value(
            req, dictionary, "CC-Request-Type"
        )
        assert value(ans, dictionary, "CC-Request-Number") == value(
            req, dictionary, "CC-Request-Number"
        )
        assert parse_message(encode_message(ans), dictionary.is_grouped).error is None
    # the vendor AVP keeps the trace's flags: vendor 3902, M bit clear
    lang = find(ini, dictionary, "Prefered-Language")
    assert lang is not None
    assert (lang.vendor_id, lang.flags & 0x40) == (3902, 0)
    # TERMINATE keeps the real OCS's fixed timestamp
    assert value(term, dictionary, "Event-Timestamp").startswith("1999-11-30")


def test_session_requests_and_logging(dictionary, tmp_path):
    reqs = [ccr(dictionary, 1, 0), ccr(dictionary, 2, 1), ccr(dictionary, 3, 2)]
    ocs, _answers = asyncio.run(exchange(dictionary, tmp_path, reqs))

    assert ocs.stats["requests"] == 3
    assert ocs.stats["by_request_type"] == {"1": 1, "2": 1, "3": 1}
    assert ocs.stats["by_result_code"] == {"2001": 3}
    log = [json.loads(line) for line in (tmp_path / "messages.jsonl").read_text().splitlines()]
    assert [d["meta"]["direction"] for d in log] == ["rx", "tx"] * 3
    assert log[0]["meta"]["peer"] == MEDIATION.origin_host
    assert log[1]["header"]["command_name"] == "Credit-Control-Answer"
    assert not any(d.get("findings") for d in log[1::2])  # answers are clean for the dictionary


def test_result_code_and_timestamp_offset(dictionary, tmp_path):
    cfg = OcsConfig(
        listen_host="127.0.0.1", listen_port=0, result_code=4012, event_timestamp_offset=3600
    )
    before = time.time()
    _, [ans] = asyncio.run(exchange(dictionary, tmp_path, [ccr(dictionary)], cfg))
    assert value(ans, dictionary, "Result-Code") == 4012
    stamp = datetime.fromisoformat(value(ans, dictionary, "Event-Timestamp").replace("Z", "+00:00"))
    assert 3598 <= stamp.timestamp() - before <= 3602


def test_request_type_without_template_gets_5012(dictionary, tmp_path):
    _, [ans] = asyncio.run(exchange(dictionary, tmp_path, [ccr(dictionary, 4, 0)]))
    assert value(ans, dictionary, "Result-Code") == 5012
    assert value(ans, dictionary, "CC-Request-Type") == 4


def test_other_commands_get_3001_with_error_bit(dictionary, tmp_path):
    asr = build(
        dictionary,
        274,
        4,
        [
            avp("Session-Id", "x;1"),
            avp("Origin-Host", MEDIATION.origin_host),
            avp("Origin-Realm", MEDIATION.origin_realm),
            avp("Destination-Realm", "voice.prod.voo.effortel.com"),
            avp("Destination-Host", "prod1.voice.voo.effortel.com"),
            avp("Auth-Application-Id", 4),
        ],
        request=True,
    )
    _, [ans] = asyncio.run(exchange(dictionary, tmp_path, [asr]))
    assert value(ans, dictionary, "Result-Code") == 3001
    assert ans.flags & 0x20


def test_connects_out_and_answers_ccrs_on_that_connection(dictionary, tmp_path):
    async def run():
        connected: asyncio.Queue = asyncio.Queue()
        mediation = await serve(
            "127.0.0.1", 0, dictionary, MEDIATION, on_connect=connected.put_nowait
        )
        port = mediation.sockets[0].getsockname()[1]
        cfg = OcsConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            connect=[f"127.0.0.1:{port}"],
            reconnect_interval=0.1,
        )
        ocs = Ocs(cfg, dictionary, tmp_path, echo=lambda *_: None)
        await ocs.start()
        try:
            peer = await asyncio.wait_for(connected.get(), 2)
            ans = await peer.request(ccr(dictionary), 2)
            # drop the link: the emulator reconnects by itself
            await peer.close()
            again = await asyncio.wait_for(connected.get(), 2)
            return peer.remote_host, ans, again
        finally:
            await ocs.stop()
            mediation.close()

    host, ans, again = asyncio.run(run())
    assert host == "prod1.voice.voo.effortel.com"
    assert value(ans, dictionary, "Result-Code") == 2001
    assert names(ans, dictionary) == INITIAL_LAYOUT
    assert again is not None


def test_templates_are_reloaded_when_the_file_changes(dictionary, tmp_path):
    import os

    from diamemu.server.ocs import DEFAULT_TEMPLATES

    path = tmp_path / "templates.json"
    data = json.loads(DEFAULT_TEMPLATES.read_text())
    path.write_text(json.dumps(data))
    messages: list[str] = []
    cfg = OcsConfig(listen_host="127.0.0.1", listen_port=0, templates=str(path))
    ocs = Ocs(cfg, dictionary, echo=messages.append)

    def touch():  # make sure the change is visible even on coarse timestamps
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))

    async def send(req):
        _, [ans] = await exchange_with(ocs, [req])
        return ans

    async def exchange_with(o, reqs):
        _, port = await o.start()
        try:
            peer = await connect("127.0.0.1", port, dictionary, MEDIATION)
            answers = [await peer.request(r, 2) for r in reqs]
            await peer.close()
            return o, answers
        finally:
            await o.stop()

    assert granted_time(asyncio.run(send(ccr(dictionary))), dictionary) == 1

    # edit: grant 60 s on INITIAL
    data["1"]["avps"][9]["children"][0]["children"][0]["value"] = 60
    path.write_text(json.dumps(data))
    touch()
    assert granted_time(asyncio.run(send(ccr(dictionary))), dictionary) == 60
    assert any("templates reloaded" in m for m in messages)

    # a broken edit is rejected and the last good templates stay in use
    data["1"]["avps"].append({"name": "No-Such-AVP", "value": 1})
    path.write_text(json.dumps(data))
    touch()
    assert granted_time(asyncio.run(send(ccr(dictionary))), dictionary) == 60
    assert any("NOT reloaded" in m and "template 1" in m for m in messages)


def test_config_rejects_unknown_keys(tmp_path):
    bad = tmp_path / "c.json"
    bad.write_text('{"listen_prot": 1}')
    with pytest.raises(ValueError, match="listen_prot"):
        load_ocs_config(bad)
