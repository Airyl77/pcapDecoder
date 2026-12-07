import json
from pathlib import Path

import pytest

from diamemu.cli import main
from diamemu.server.templates import answer_to_template, build_templates
from diamemu.split import split_by_subscriber

ROOT = Path(__file__).resolve().parents[1]
VOO = ROOT / "configs" / "ocs_templates" / "voo.json"
CAPTURE_2 = ROOT / "out" / "20251201_trace_VOICE_VOO_2" / "messages.jsonl"
TS = 1764591053.0  # 2025-12-01T12:10:53Z


def avp(name, value=None, children=None, **extra):
    a = {"name": name, "flags": {"M": True, "P": False}, **extra}
    if children is not None:
        a["children"] = children
    else:
        a["value"] = value
    return a


def doc(ts, origin, realm, sid, *, request, rtype=1, number=0, rc=None, stamp=None, msisdn=None):
    avps = [avp("Session-Id", sid)]
    if rc is not None:
        avps.append(avp("Result-Code", rc, type="Enumerated", enum_name="x"))
    avps += [
        avp("Origin-Host", origin, raw_hex="00"),  # raw bytes must not survive a placeholder
        avp("Origin-Realm", realm),
        avp("Auth-Application-Id", 4),
        avp("CC-Request-Type", rtype),
        avp("CC-Request-Number", number),
    ]
    if stamp:
        avps.append(avp("Event-Timestamp", stamp))
    if msisdn:
        avps.append(
            avp(
                "Subscription-Id",
                children=[avp("Subscription-Id-Type", 0), avp("Subscription-Id-Data", msisdn)],
            )
        )
    if not request and rc == 2001:
        avps.append(
            avp(
                "Multiple-Services-Credit-Control",
                children=[
                    avp("Granted-Service-Unit", children=[avp("CC-Time", 42)]),
                    avp("Result-Code", 2001),
                ],
            )
        )
    return {
        "meta": {"ts": ts, "time": "t", "frame": int(ts * 10) % 1000},
        "header": {
            "command_code": 272,
            "application_id": 4,
            "flags": {"request": request, "proxiable": True, "error": False},
            "hop_by_hop": int(ts * 10),
            "end_to_end": int(ts * 10),
        },
        "avps": avps,
    }


MED = ("VOICE-OBE.drftit3.ipbb.prod.be", "ipbb.prod.be")
OCS = ("prod1.voice.voo.effortel.com", "voice.prod.voo.effortel.com")


def capture(tmp_path):
    docs = [
        # subscriber A: INITIAL answered 4012 first, then a later session gets 2001
        doc(TS, *MED, "a;1", request=True, msisdn="324001"),
        doc(TS + 0.1, *OCS, "a;1", request=False, rc=4012, stamp="1999-11-30T09:00:00Z"),
        doc(TS + 1, *MED, "a;2", request=True, msisdn="324001"),
        doc(TS + 1.1, *OCS, "a;2", request=False, rc=2001, stamp="2025-12-01T13:10:54Z"),
        doc(TS + 2, *MED, "a;2", request=True, rtype=3, number=1, msisdn="324001"),
        doc(TS + 2.1, *OCS, "a;2", request=False, rtype=3, number=1, rc=2001,
            stamp="1999-11-30T09:00:00Z"),
        # subscriber B: only a rejected INITIAL
        doc(TS + 3, *MED, "b;1", request=True, msisdn="324002"),
        doc(TS + 3.1, *OCS, "b;1", request=False, rc=4012, stamp="1999-11-30T09:00:00Z"),
        # the mediation app's answer to the operator is not an OCS answer
        doc(TS + 3.2, *MED, "b;1", request=False, rc=4012),
    ]  # fmt: skip
    path = tmp_path / "cap" / "messages.jsonl"
    path.parent.mkdir()
    path.write_text("".join(json.dumps(d) + "\n" for d in docs))
    return path


def by_name(avps):
    return {a["name"]: a for a in avps}


def test_answer_becomes_template_with_placeholders():
    ans = doc(TS, *OCS, "s;1", request=False, rc=2001, stamp="2025-12-01T13:10:54Z")
    t = by_name(answer_to_template(ans))
    assert t["Session-Id"]["value"] == "$session_id"
    assert t["Origin-Host"] == {"name": "Origin-Host", "flags": {"M": True, "P": False},
                                "value": "$origin_host"}  # fmt: skip
    assert t["Result-Code"]["value"] == "$result_code"
    assert "enum_name" not in t["Result-Code"] and "type" not in t["Result-Code"]
    assert t["Event-Timestamp"]["value"] == "$now"  # live time (local, +1 h) follows the clock
    assert t["Auth-Application-Id"]["value"] == 4
    mscc = by_name(t["Multiple-Services-Credit-Control"]["children"])
    assert mscc["Result-Code"]["value"] == 2001  # nested codes stay as recorded

    rejected = by_name(
        answer_to_template(
            doc(TS, *OCS, "s;1", request=False, rc=4012, stamp="1999-11-30T09:00:00Z")
        )
    )
    assert rejected["Result-Code"]["value"] == 4012
    assert rejected["Event-Timestamp"]["value"] == "1999-11-30T09:00:00Z"


def test_prefers_success_and_fills_missing_types_from_base(tmp_path):
    content, report = build_templates([capture(tmp_path)], base=VOO)
    assert content["1"]["source"]["result_code"] == 2001  # 4012 came first, 2001 preferred
    assert content["1"]["source"]["subscriber"] == "324001"
    assert content["3"]["source"]["session_id"] == "a;2"
    assert "from_base" in content["2"]["source"]
    assert content["2"]["avps"] == json.loads(VOO.read_text())["2"]["avps"]
    assert report["answers"] == 4  # the mediation app's own answer is not counted


def test_only_one_subscriber_via_split_directory(tmp_path):
    split_by_subscriber([capture(tmp_path)], tmp_path / "subs")
    content, _ = build_templates([tmp_path / "subs" / "324002"])
    assert list(content) == ["_comment", "1"]
    assert by_name(content["1"]["avps"])["Result-Code"]["value"] == 4012


def test_cli_writes_a_file_the_emulator_accepts(tmp_path, capsys):
    out = tmp_path / "t.json"
    assert main(["template", str(capture(tmp_path)), "--msisdn", "324002", "-o", str(out)]) == 0
    assert set(json.loads(out.read_text())) == {"_comment", "1", "2", "3"}
    assert "Result-Code 4012" in capsys.readouterr().out


def test_cli_reports_input_without_ocs_answers(tmp_path):
    empty = tmp_path / "e.jsonl"
    empty.write_text("")
    assert main(["template", str(empty), "-o", str(tmp_path / "t.json")]) == 1
    assert not (tmp_path / "t.json").exists()


@pytest.mark.skipif(not CAPTURE_2.exists(), reason="decoded VOICE_VOO_2 capture not present")
def test_reproduces_the_shipped_voo_templates(tmp_path):
    content, _ = build_templates([CAPTURE_2])
    voo = json.loads(VOO.read_text())
    for rtype in ("1", "2", "3"):
        assert content[rtype]["avps"] == voo[rtype]["avps"]
