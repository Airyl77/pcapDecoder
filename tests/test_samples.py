"""End-to-end checks on the sample captures. Expected counts were established
independently of the reassembly code, by counting distinct (flow, seq) pairs and
SCTP DATA chunks directly from the packets.
"""

import json
from pathlib import Path

import pytest

from diamemu.decode import decode_pcap
from diamemu.dictionary import Dictionary

SAMPLES = Path(__file__).resolve().parents[1] / "pcap samples"
CASES = [
    ("ConnectXData.pcap", 12, 8, 6),
    ("20251201_trace_VOICE_VOO_2.pcap", 9846, 0, 4923),
    ("20251201_trace_VOICE_VOO.pcap", 12628, 1176, 6309),
]


@pytest.fixture(scope="module")
def dictionary():
    return Dictionary.load()


@pytest.mark.parametrize("name,messages,duplicates,pairs", CASES)
def test_sample(name, messages, duplicates, pairs, dictionary, tmp_path):
    pcap = SAMPLES / name
    if not pcap.exists():
        pytest.skip(f"{name} not available")
    report = decode_pcap(pcap, tmp_path, dictionary)

    assert report["messages"] == messages
    assert report["transport"]["tcp_duplicates"] == duplicates
    assert report["pairs"] == pairs
    assert report["roundtrip_failures"] == []
    assert report["unknown_avps"] == {}
    assert "malformed" not in report["findings_by_kind"]
    assert "raw_fallback" not in report["findings_by_kind"]
    assert report["transport"]["tcp_bytes_unused"] == 0

    lines = (tmp_path / "messages.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == messages
    stamps = [json.loads(line)["meta"]["ts"] for line in lines]
    assert stamps == sorted(stamps)
