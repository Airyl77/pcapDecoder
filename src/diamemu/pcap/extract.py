"""Pull Diameter messages out of a capture, in timestamp order."""

from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path

from .net import PROTO_TCP, IpFragment, Segment, parse_packet
from .reader import read_packets
from .streams import TcpStream, valid_header

DEFAULT_PORTS = frozenset({3868})
SCTP_PPID_DIAMETER = 46
SCTP_B_BIT = 0x02
SCTP_E_BIT = 0x01


@dataclass
class RawMessage:
    frame: int
    ts: float
    transport: str
    src: str
    dst: str
    flow: str
    connection: str
    data: bytes


@dataclass
class ExtractStats:
    packets: int = 0
    truncated_packets: int = 0
    ip_fragments_skipped: int = 0
    tcp_segments: int = 0
    tcp_duplicates: int = 0
    tcp_salvaged: int = 0
    tcp_incomplete_messages: int = 0
    tcp_bytes_unused: int = 0
    tcp_non_diameter_flows: int = 0
    sctp_data_chunks: int = 0
    sctp_duplicates: int = 0
    sctp_other_ppid: int = 0
    sctp_invalid: int = 0
    sctp_incomplete: int = 0

    def as_dict(self) -> dict:
        return asdict(self)


class _SctpFlow:
    def __init__(self) -> None:
        self.seen: set[int] = set()
        self.partial: dict[int, tuple[int, bytearray]] = {}  # stream -> (last TSN, data)


def _connection(a: str, b: str, transport: str) -> str:
    return f"{transport} " + " ".join(sorted((a, b)))


def _sctp_messages(flow: _SctpFlow, seg: Segment, stats: ExtractStats) -> Iterator[bytes]:
    for chunk in seg.chunks:
        stats.sctp_data_chunks += 1
        if chunk.tsn in flow.seen:
            stats.sctp_duplicates += 1
            continue
        flow.seen.add(chunk.tsn)
        if chunk.ppid not in (SCTP_PPID_DIAMETER, 0):
            stats.sctp_other_ppid += 1
            continue
        begin, end = chunk.flags & SCTP_B_BIT, chunk.flags & SCTP_E_BIT
        if begin:
            if chunk.stream in flow.partial:
                stats.sctp_incomplete += 1
            data = bytearray(chunk.payload)
        else:
            last, data = flow.partial.get(chunk.stream, (None, None))
            if data is None or last is None or (last + 1) % (1 << 32) != chunk.tsn:
                stats.sctp_incomplete += 1
                flow.partial.pop(chunk.stream, None)
                continue
            data += chunk.payload
        if not end:
            flow.partial[chunk.stream] = (chunk.tsn, data)
            continue
        flow.partial.pop(chunk.stream, None)
        if valid_header(data) and int.from_bytes(data[1:4], "big") == len(data):
            yield bytes(data)
        else:
            stats.sctp_invalid += 1


def extract_messages(
    path: str | Path,
    ports: Collection[int] = DEFAULT_PORTS,
    stats: ExtractStats | None = None,
) -> Iterator[RawMessage]:
    """Yield messages ordered by capture timestamp.

    Packets are sorted first because a capture merged from several tap points
    isn't always in time order. Flows touching `ports` are assumed to be
    Diameter; others must prove themselves. A message is stamped with the
    packet that completed it.
    """
    stats = stats if stats is not None else ExtractStats()
    tcp: dict[tuple, TcpStream] = {}
    sctp: dict[tuple, _SctpFlow] = {}

    for pkt in sorted(read_packets(path), key=lambda p: p.ts):
        stats.packets += 1
        stats.truncated_packets += pkt.truncated
        try:
            seg = parse_packet(pkt)
        except IpFragment:
            stats.ip_fragments_skipped += 1
            continue
        if seg is None:
            continue
        src, dst = f"{seg.src}:{seg.sport}", f"{seg.dst}:{seg.dport}"
        if seg.proto == PROTO_TCP:
            if not seg.payload:
                continue
            key = (src, dst)
            stream = tcp.get(key)
            if stream is None:
                stream = tcp[key] = TcpStream(seg.sport in ports or seg.dport in ports)
            for raw in stream.add(seg.seq, seg.payload):
                yield RawMessage(
                    pkt.number,
                    pkt.ts,
                    "tcp",
                    src,
                    dst,
                    f"tcp {src}->{dst}",
                    _connection(src, dst, "tcp"),
                    raw,
                )
        else:
            flow = sctp.setdefault((seg.sport, seg.dport, seg.vtag), _SctpFlow())
            for raw in _sctp_messages(flow, seg, stats):
                yield RawMessage(
                    pkt.number,
                    pkt.ts,
                    "sctp",
                    src,
                    dst,
                    f"sctp {src}->{dst}",
                    _connection(src, dst, "sctp"),
                    raw,
                )

    for stream in tcp.values():
        if not stream.proven:
            stats.tcp_non_diameter_flows += 1
            continue
        stats.tcp_segments += stream.segments
        stats.tcp_duplicates += stream.duplicates
        stats.tcp_salvaged += stream.salvaged
        stats.tcp_incomplete_messages += stream.incomplete_messages
        stats.tcp_bytes_unused += stream.unused_bytes
    stats.sctp_incomplete += sum(len(f.partial) for f in sctp.values())
