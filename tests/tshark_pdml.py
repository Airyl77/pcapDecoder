"""Runs tshark over a capture and reads its Diameter dissection from PDML."""

from __future__ import annotations

import contextlib
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

# The sample captures are filtered and merged from several tap points. With
# TCP analysis on, tshark treats most segments as retransmissions or
# out-of-order and doesn't dissect them (78 of 9846 messages in one capture),
# so every segment is dissected on its own instead. tshark therefore also
# reports the duplicates that our decoder removes.
PREFERENCES = (
    "tcp.analyze_sequence_numbers:FALSE",
    "tcp.desegment_tcp_streams:FALSE",
    "tcp.reassemble_out_of_order:FALSE",
    "diameter.desegment:FALSE",
)


@dataclass
class TsharkAvp:
    code: int
    name: str
    flags: int
    length: int
    raw: str
    vendor_id: int | None = None
    showname: str = ""
    show: str | None = None
    value: str | None = None
    children: list[TsharkAvp] = field(default_factory=list)


@dataclass
class TsharkMessage:
    frame: int
    src: str
    dst: str
    version: int = 0
    flags: int = 0
    length: int = 0
    command_code: int = 0
    application_id: int = 0
    hop_by_hop: int = 0
    end_to_end: int = 0
    avps: list[TsharkAvp] = field(default_factory=list)


def _parse_avp(el: ET.Element) -> TsharkAvp:
    avp = TsharkAvp(0, "", 0, 0, el.get("value", ""), showname=el.get("showname", ""))
    leaf = None
    for child in el:
        name = child.get("name", "")
        if name == "diameter.avp.code":
            avp.code = int(child.attrib["show"])
            # "AVP Code: 263 Session-Id"
            avp.name = child.attrib["showname"].split(": ", 1)[1].split(" ", 1)[1]
        elif name == "diameter.avp.flags":
            avp.flags = int(child.attrib["show"], 16)
        elif name == "diameter.avp.len":
            avp.length = int(child.attrib["show"])
        elif name == "diameter.avp.vendorId":
            avp.vendor_id = int(child.attrib["show"])
        elif name == "diameter.avp":
            avp.children.append(_parse_avp(child))
        elif leaf is None and name.startswith("diameter.") and name != "diameter.avp.pad":
            leaf = child
    if leaf is not None:
        avp.show, avp.value = leaf.get("show"), leaf.get("value")
        avp.children += [_parse_avp(c) for c in leaf if c.get("name") == "diameter.avp"]
    return avp


def _fields(proto: ET.Element) -> dict[str, ET.Element]:
    return {f.attrib["name"]: f for f in proto.iter("field")}


def _parse_message(proto: ET.Element, frame: int, src: str, dst: str) -> TsharkMessage:
    msg = TsharkMessage(frame, src, dst)
    for f in proto:
        name, show = f.get("name"), f.get("show", "")
        if name == "diameter.version":
            msg.version = int(show, 16)
        elif name == "diameter.length":
            msg.length = int(show)
        elif name == "diameter.flags":
            msg.flags = int(show, 16)
        elif name == "diameter.cmd.code":
            msg.command_code = int(show)
        elif name == "diameter.applicationId":
            msg.application_id = int(show)
        elif name == "diameter.hopbyhopid":
            msg.hop_by_hop = int(show, 16)
        elif name == "diameter.endtoendid":
            msg.end_to_end = int(show, 16)
        elif name == "diameter.avp":
            msg.avps.append(_parse_avp(f))
    return msg


def _parse_packet(packet: ET.Element) -> list[TsharkMessage]:
    protos = {p.get("name"): p for p in packet.findall("proto")}
    frame = int(_fields(protos["geninfo"])["num"].attrib["show"])
    ip = _fields(protos["ip"] if "ip" in protos else protos["ipv6"])
    prefix = "ip" if "ip" in protos else "ipv6"
    transport = "tcp" if "tcp" in protos else "sctp"
    l4 = {
        n: _fields(protos[transport])[f"{transport}.{n}"].get("show")
        for n in ("srcport", "dstport")
    }
    src = f"{ip[prefix + '.src'].get('show')}:{l4['srcport']}"
    dst = f"{ip[prefix + '.dst'].get('show')}:{l4['dstport']}"
    return [
        _parse_message(p, frame, src, dst)
        for p in packet.findall("proto")
        if p.get("name") == "diameter"
    ]


def dissect(pcap: Path, ports: tuple[int, ...], dictionary_dir: Path) -> list[TsharkMessage]:
    """Dissect pcap with tshark, using the Diameter dictionary in dictionary_dir.

    The project's dictionary has operator AVPs the one shipped with Wireshark
    lacks, so tshark is pointed at it through a throwaway data directory. Only
    the definitions are shared; the dissector itself stays independent.
    """
    with tshark_env(dictionary_dir) as env:
        return _run(pcap, ports, env)


@contextlib.contextmanager
def tshark_env(dictionary_dir: Path):
    """Environment for running tshark with dictionary_dir as its Diameter dictionary."""
    with tempfile.TemporaryDirectory() as data_dir:
        (Path(data_dir) / "diameter").symlink_to(dictionary_dir.resolve())
        yield {**os.environ, "TZ": "UTC", "WIRESHARK_DATA_DIR": data_dir}


def _run(pcap: Path, ports: tuple[int, ...], env: dict) -> list[TsharkMessage]:
    cmd = ["tshark", "-r", str(pcap), "-Y", "diameter", "-T", "pdml"]
    for pref in PREFERENCES:
        cmd += ["-o", pref]
    for port in ports:
        cmd += ["-d", f"tcp.port=={port},diameter", "-d", f"sctp.port=={port},diameter"]
    out: list[TsharkMessage] = []
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env) as proc:
        assert proc.stdout is not None
        for _, el in ET.iterparse(proc.stdout):
            if el.tag == "packet":
                out += _parse_packet(el)
                el.clear()
    if proc.returncode:
        raise RuntimeError(f"tshark exited with {proc.returncode}")
    return out
