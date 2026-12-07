"""Field-by-field comparison of our decoding with tshark's.

tshark uses its own installed dictionaries and dissector, so it is an
independent check of what the decoder writes to JSON.
"""

import json
import shutil
from collections import Counter, defaultdict
from pathlib import Path

import pytest
from tshark_pdml import TsharkAvp, TsharkMessage, dissect

from diamemu.codec import AVP_VENDOR, FLAG_REQUEST, Message, encode_message
from diamemu.decode import decode_pcap
from diamemu.dictionary import Dictionary, default_dictionary_path
from diamemu.jsonio import dict_to_message

pytestmark = [
    pytest.mark.tshark,
    pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed"),
]

SAMPLES = Path(__file__).resolve().parents[1] / "pcap samples"
DICTIONARY_DIR = default_dictionary_path().parent
INSTALLED_DICTIONARY = Path("/usr/share/wireshark/diameter/dictionary.xml")
CAPTURES = {
    "ConnectXData.pcap": (),
    "20251201_trace_VOICE_VOO_2.pcap": (3869, 3875),
    "20251201_trace_VOICE_VOO.pcap": (3869, 3875),
}


@pytest.fixture(scope="module")
def dictionary():
    return Dictionary.load()


@pytest.fixture(scope="module", params=CAPTURES, ids=lambda n: n.removesuffix(".pcap"))
def capture(request, dictionary, tmp_path_factory):
    name = request.param
    pcap = SAMPLES / name
    if not pcap.exists():
        pytest.skip(f"{name} not available")
    outdir = tmp_path_factory.mktemp("decoded")
    report = decode_pcap(pcap, outdir, dictionary, ports={3868, *CAPTURES[name]})
    with open(outdir / "messages.jsonl", encoding="utf-8") as f:
        docs = [json.loads(line) for line in f]
    return report, docs, dissect(pcap, CAPTURES[name], DICTIONARY_DIR)


def pair_by_frame(docs: list[dict], theirs: list[TsharkMessage]):
    """Yield (our document, tshark message) for every message we emitted."""
    by_frame = defaultdict(list)
    for t in theirs:
        by_frame[t.frame].append(t)
    for doc in docs:
        yield doc, by_frame[doc["meta"]["frame"]].pop(0)


def assert_clean(problems: list[str]) -> None:
    summary = Counter(p.split(" | ")[0] for p in problems)
    detail = "\n".join(problems[:15])
    assert not problems, f"{len(problems)} mismatches\n{summary.most_common(15)}\n{detail}"


def identity(src, dst, msg_length, flags, code, hbh, e2e):
    return (src, dst, msg_length, flags, code, hbh, e2e)


def our_identity(doc: dict, length: int, flags: int) -> tuple:
    h, m = doc["header"], doc["meta"]
    return identity(
        m["src"], m["dst"], length, flags, h["command_code"], h["hop_by_hop"], h["end_to_end"]
    )


def their_identity(t: TsharkMessage) -> tuple:
    return identity(t.src, t.dst, t.length, t.flags, t.command_code, t.hop_by_hop, t.end_to_end)


def test_every_tshark_message_is_decoded_or_a_known_duplicate(capture, dictionary):
    report, docs, theirs = capture
    ours = {}
    for doc in docs:
        msg = dict_to_message(doc, dictionary)
        ours[our_identity(doc, len(encode_message(msg)), msg.flags)] = doc

    assert [t for t in theirs if their_identity(t) not in ours] == []
    assert len(theirs) == len(docs) + report["transport"]["tcp_duplicates"]


def test_every_decoded_message_was_seen_by_tshark(capture):
    _, docs, theirs = capture
    assert {d["meta"]["frame"] for d in docs} <= {t.frame for t in theirs}


def test_headers_match(capture, dictionary):
    _, docs, theirs = capture
    problems = []
    for doc, t in pair_by_frame(docs, theirs):
        h = doc["header"]
        msg = dict_to_message(doc, dictionary)
        got = (
            msg.version,
            msg.flags,
            len(encode_message(msg)),
            h["command_code"],
            h["application_id"],
            h["hop_by_hop"],
            h["end_to_end"],
            doc["meta"]["src"],
            doc["meta"]["dst"],
        )
        want = (
            t.version,
            t.flags,
            t.length,
            t.command_code,
            t.application_id,
            t.hop_by_hop,
            t.end_to_end,
            t.src,
            t.dst,
        )
        if got != want:
            problems.append(f"header | frame {t.frame}: ours {got} tshark {want}")
    assert_clean(problems)


def compare_structure(ours: dict, t: TsharkAvp, path: str, problems: list[str]) -> None:
    path = f"{path}/{ours.get('name', ours['code'])}"
    flags = ours["flags"]
    got_flags = (0x40 if flags["M"] else 0) | (0x20 if flags["P"] else 0)
    got_flags |= AVP_VENDOR if "vendor_id" in ours else 0
    got_flags |= ours.get("reserved_flags", 0)
    if (ours["code"], ours.get("vendor_id")) != (t.code, t.vendor_id):
        problems.append(f"code/vendor | {path}: tshark {t.vendor_id}:{t.code}")
    if got_flags != t.flags:
        problems.append(f"flags | {path}: ours {got_flags:#x} tshark {t.flags:#x}")
    if ours.get("name", "Unknown") != t.name:
        problems.append(f"name | {path}: tshark calls it {t.name!r}")
    children = ours.get("children", [])
    if len(children) != len(t.children):
        problems.append(f"children | {path}: ours {len(children)} tshark {len(t.children)}")
        return
    for c, tc in zip(children, t.children, strict=True):
        compare_structure(c, tc, path, problems)


def test_avp_trees_match(capture):
    _, docs, theirs = capture
    problems = []
    for doc, t in pair_by_frame(docs, theirs):
        name = doc["header"]["command_name"]
        if len(doc["avps"]) != len(t.avps):
            problems.append(
                f"count | frame {t.frame}: ours {len(doc['avps'])} tshark {len(t.avps)}"
            )
            continue
        for ours, theirs_avp in zip(doc["avps"], t.avps, strict=True):
            compare_structure(ours, theirs_avp, name, problems)
    assert_clean(problems)


def test_avp_bytes_match(capture, dictionary):
    _, docs, theirs = capture
    problems = []
    for doc, t in pair_by_frame(docs, theirs):
        msg = dict_to_message(doc, dictionary)
        for avp, theirs_avp in zip(msg.avps, t.avps, strict=False):
            wire = encode_message(Message(0, 0, avps=[avp]))[20:]
            size = theirs_avp.length * 2
            if wire.hex()[:size] != theirs_avp.raw[:size]:
                problems.append(f"bytes | frame {t.frame} AVP {avp.code}")
    assert_clean(problems)


def parse_tshark_time(show: str) -> str:
    # "2025-12-01T12:10:53.000000000Z", rendered in UTC because dissect() sets TZ
    return show.split(".")[0].removesuffix("Z") + "Z"


def compare_value(ours: dict, t: TsharkAvp, kind: str, path: str, problems: list[str]) -> None:
    """Compare a decoded value with tshark's rendering of it."""
    value = ours["value"]
    if kind in ("int32", "int64", "uint32", "uint64", "enum"):
        same = t.show is not None and int(t.show, 0) == value
    elif kind in ("float32", "float64"):
        same = t.show is not None and float(t.show) == pytest.approx(value, rel=1e-5)
    elif kind in ("address", "ip"):
        # tshark's "show" can be the raw bytes; the label always has the address
        same = t.showname.split(": ", 1)[1] == value
    elif kind == "time":
        same = t.show is not None and parse_tshark_time(t.show) == value
    elif kind == "utf8":
        same = t.show == value or t.value == bytes(value, "utf-8").hex()
    else:
        same = t.value == value
    if not same:
        problems.append(f"{kind} | {path}: ours {value!r} tshark {t.show!r}")


def walk_values(ours: dict, t: TsharkAvp, dictionary, path: str, problems: list[str]) -> None:
    path = f"{path}/{ours.get('name', ours['code'])}"
    for c, tc in zip(ours.get("children", []), t.children, strict=False):
        walk_values(c, tc, dictionary, path, problems)
    if "value" not in ours:
        return
    defn = dictionary.avp(ours["code"], ours.get("vendor_id", 0))
    kind = ours.get("encoding") or {"text_or_octets": "utf8"}.get(defn.kind, defn.kind)
    compare_value(ours, t, kind, path, problems)


def test_values_match(capture, dictionary):
    _, docs, theirs = capture
    problems = []
    for doc, t in pair_by_frame(docs, theirs):
        for ours, theirs_avp in zip(doc["avps"], t.avps, strict=False):
            walk_values(ours, theirs_avp, dictionary, doc["header"]["command_name"], problems)
    assert_clean(problems)


def walk_enums(ours: dict, t: TsharkAvp, path: str, problems: list[str]) -> None:
    path = f"{path}/{ours.get('name', ours['code'])}"
    for c, tc in zip(ours.get("children", []), t.children, strict=False):
        walk_enums(c, tc, path, problems)
    if ours.get("type") != "Enumerated" or "value" not in ours:
        return
    label = ours.get("enum_name")
    # "Subscription-Id-Type: END_USER_E164 (0)", or "Unknown (12)" when undefined
    their_label = t.showname.split(": ", 1)[1].rsplit(" (", 1)[0]
    if (label or "Unknown") != their_label:
        problems.append(f"enum | {path}={ours['value']}: ours {label!r} tshark {their_label!r}")


def test_enum_labels_match(capture):
    _, docs, theirs = capture
    problems = []
    for doc, t in pair_by_frame(docs, theirs):
        for ours, theirs_avp in zip(doc["avps"], t.avps, strict=False):
            walk_enums(ours, theirs_avp, doc["header"]["command_name"], problems)
    assert_clean(problems)


def test_command_direction_matches(capture):
    _, docs, theirs = capture
    for doc, t in pair_by_frame(docs, theirs):
        assert doc["header"]["flags"]["request"] == bool(t.flags & FLAG_REQUEST)


@pytest.mark.skipif(not INSTALLED_DICTIONARY.exists(), reason="no installed dictionary")
def test_installed_wireshark_dictionary_loads():
    installed = Dictionary.load(INSTALLED_DICTIONARY)
    assert installed.missing_files == []
    assert getattr(installed.avp(416), "name", None) == "CC-Request-Type"
    assert getattr(installed.avp(873, 10415), "name", None) == "Service-Information"
