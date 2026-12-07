import json
from pathlib import Path

import pytest

from diamemu.client import load_config, select_sessions
from diamemu.split import split_by_subscriber

ROOT = Path(__file__).resolve().parents[1]
DECODED = [ROOT / "out" / n / "messages.jsonl" for n in ("20251201_trace_VOICE_VOO",)]


def msg(ts, origin, realm, sid, *, request, number=0, rtype=1, e2e=1, hbh=1, msisdn=None, rc=None):
    avps = [
        {"name": "Session-Id", "value": sid},
        {"name": "Origin-Host", "value": origin},
        {"name": "Origin-Realm", "value": realm},
    ]
    if request:
        avps.append({"name": "Destination-Realm", "value": "ipbb.prod.be"})
    if rc is not None:
        avps.append({"name": "Result-Code", "value": rc})
    avps += [
        {"name": "CC-Request-Type", "value": rtype},
        {"name": "CC-Request-Number", "value": number},
    ]
    if msisdn:
        avps.append(
            {
                "name": "Subscription-Id",
                "children": [
                    {"name": "Subscription-Id-Type", "value": 0},
                    {"name": "Subscription-Id-Data", "value": msisdn},
                ],
            }
        )
    return {
        "meta": {"ts": ts, "time": f"t{ts}"},
        "header": {
            "command_code": 272,
            "application_id": 4,
            "flags": {"request": request, "proxiable": True, "error": False},
            "hop_by_hop": hbh,
            "end_to_end": e2e,
        },
        "avps": avps,
    }


OP = ("mul-rhino1-prod.rhino.osg", "osg.orange.be")
MED = ("VOICE-OBE.drfbor1.ipbb.prod.be", "ipbb.prod.be")
OCS = ("prod1.voice.voo.effortel.com", "voice.prod.voo.effortel.com")


def capture(tmp_path):
    a, b = "op;1", "op;2"
    docs = [
        # subscriber 32400000001: operator CCR-I, mediation CCR to OCS seen at two tap
        # points (relay rewrote Hop-by-Hop), OCS answer, mediation answer to operator
        msg(1.0, *OP, a, request=True, e2e=10, hbh=1, msisdn="32400000001"),
        msg(1.1, *MED, a, request=True, e2e=20, hbh=2, msisdn="32400000001"),
        msg(1.2, *MED, a, request=True, e2e=20, hbh=99, msisdn="32400000001"),
        msg(1.3, *OCS, a, request=False, e2e=20, hbh=2, rc=2001),
        msg(1.4, *MED, a, request=False, e2e=10, hbh=1, rc=2001),
        # the operator CCR captured twice at the same point
        msg(1.0, *OP, a, request=True, e2e=10, hbh=1, msisdn="32400000001"),
        # subscriber 32400000002: answered by the mediation app without the OCS
        msg(2.0, *OP, b, request=True, e2e=30, hbh=3, msisdn="32400000002"),
        msg(2.1, *MED, b, request=False, e2e=30, hbh=3, rc=5030),
    ]
    path = tmp_path / "cap" / "messages.jsonl"
    path.parent.mkdir()
    path.write_text("".join(json.dumps(d) + "\n" for d in docs))
    return path


def read(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_split_by_subscriber_into_input_and_output(tmp_path):
    out = tmp_path / "subs"
    summary = split_by_subscriber([capture(tmp_path)], out)

    assert summary["subscribers"] == 2
    assert summary["copies_dropped"] == 2  # relay copy and repeated capture
    one_in, one_out = read(out / "32400000001/input.jsonl"), read(out / "32400000001/output.jsonl")
    assert [d["meta"]["ts"] for d in one_in] == [1.0, 1.3]  # operator CCR, OCS CCA
    assert [d["meta"]["ts"] for d in one_out] == [1.1, 1.4]  # CCR to OCS, CCA to operator
    assert {d["meta"]["capture"] for d in one_in + one_out} == {"cap"}
    assert len(read(out / "32400000002/output.jsonl")) == 1

    index = json.loads((out / "index.json").read_text())
    s = index["subscribers"]["32400000001"]["sessions"][0]
    assert (s["operator_requests"], s["request_types"], s["terminated"]) == (1, [1], False)


def test_only_selected_subscribers(tmp_path):
    out = tmp_path / "subs"
    summary = split_by_subscriber([capture(tmp_path)], out, only=["32400000002"])
    assert summary["subscribers"] == 1
    assert sorted(p.name for p in out.iterdir()) == ["32400000002", "index.json"]


def test_input_file_is_replayable(tmp_path):
    out = tmp_path / "subs"
    split_by_subscriber([capture(tmp_path)], out)
    cfg = load_config(
        None,
        inputs=[str(out / "32400000001/input.jsonl")],
        origin_hosts=["*.rhino.osg"],
        destination_realm="ipbb.prod.be",
    )
    sessions, _ = select_sessions(cfg)
    assert [len(s.requests) for s in sessions] == [1]  # the OCS answer is not replayed


@pytest.mark.skipif(not DECODED[0].exists(), reason="decoded VOICE_VOO capture not present")
def test_every_operator_request_lands_in_exactly_one_subscriber(tmp_path):
    out = tmp_path / "subs"
    split_by_subscriber(DECODED, out)
    base = load_config(ROOT / "configs/mediation_lab.json", require_initial=False)
    original, _ = select_sessions(base)
    files = sorted(str(p) for p in out.glob("*/input.jsonl"))
    split, stats = select_sessions(
        load_config(ROOT / "configs/mediation_lab.json", require_initial=False, inputs=files)
    )
    assert sum(len(s.requests) for s in split) == sum(len(s.requests) for s in original)
    assert stats["copies_dropped"] == 0
