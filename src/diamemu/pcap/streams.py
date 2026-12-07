"""Recovering Diameter messages from captured TCP segments.

Classic in-order reassembly does not work on the traces this tool is fed. They
are filtered per subscriber, so sequence space has holes that were never
captured, and they are merged from several tap points, so the same segment can
appear twice and sequence numbers can run backwards. Waiting for a hole to fill
would stall or lose real messages.

So each segment is taken on its own terms: one that starts with a Diameter
header starts a message, and bytes are only stitched together when a message
really does continue into the next segment.
"""

from __future__ import annotations

SEQ_MOD = 1 << 32
MAX_MESSAGE = 1 << 20
MAX_ORPHAN_BYTES = 1 << 20  # per direction


def valid_header(buf: bytes | bytearray, off: int = 0) -> bool:
    if len(buf) - off < 20 or buf[off] != 1:
        return False
    length = int.from_bytes(buf[off + 1 : off + 4], "big")
    return 20 <= length <= MAX_MESSAGE and length % 4 == 0 and not buf[off + 4] & 0x0F


def _msg_len(buf: bytes | bytearray, off: int = 0) -> int:
    return int.from_bytes(buf[off + 1 : off + 4], "big")


def salvage(buf: bytes) -> tuple[list[bytes], int]:
    """Find messages in bytes that don't start with a header, e.g. when the
    capture began mid-message. A candidate must end exactly at the end of the
    buffer or be followed by another header. Returns (messages, bytes skipped).
    """
    out: list[bytes] = []
    used = 0
    i = buf.find(1)
    while 0 <= i <= len(buf) - 20:
        if valid_header(buf, i):
            end = i + _msg_len(buf, i)
            if end == len(buf) or valid_header(buf, end):
                out.append(buf[i:end])
                used += end - i
                i = end
                continue
        i = buf.find(1, i + 1)
    return out, len(buf) - used


class TcpStream:
    """Extracts messages from one direction of a TCP connection.

    With trusted=True (a Diameter port) the flow is assumed to be Diameter.
    Otherwise it must first prove itself with a message that fits its segment.
    """

    def __init__(self, trusted: bool = False) -> None:
        self.proven = trusted
        self.trusted = trusted
        self.open: dict[int, tuple[int, bytearray]] = {}  # next seq -> (start seq, bytes)
        self.orphans: dict[int, bytes] = {}  # continuations seen before their start
        self.seen: set[tuple[int, int]] = set()
        self.emitted: dict[int, int] = {}  # start seq -> hash of message
        self.segments = 0
        self.duplicates = 0
        self.salvaged = 0
        self.discarded = 0

    def add(self, seq: int, payload: bytes) -> list[bytes]:
        self.segments += 1
        key = (seq, len(payload))
        if key in self.seen:
            self.duplicates += 1
            return []
        self.seen.add(key)
        if seq in self.open:
            start, buf = self.open.pop(seq)
            buf += payload
            return self._frame(start, buf)
        if self._starts_message(payload):
            return self._frame(seq, bytearray(payload))
        if not self.proven:
            return []
        msgs, skipped = salvage(payload)
        if msgs:
            self.salvaged += len(msgs)
            self.discarded += skipped
            return msgs
        if sum(map(len, self.orphans.values())) + len(payload) <= MAX_ORPHAN_BYTES:
            self.orphans[seq] = payload
        else:
            self.discarded += len(payload)
        return []

    def _starts_message(self, payload: bytes) -> bool:
        if not valid_header(payload):
            return False
        if self.proven:
            return True
        end = _msg_len(payload)
        return end == len(payload) or (end < len(payload) and valid_header(payload, end))

    def _frame(self, start: int, buf: bytearray) -> list[bytes]:
        out: list[bytes] = []
        off = 0
        while len(buf) - off >= 20:
            if not valid_header(buf, off):
                self.discarded += len(buf) - off
                return out
            length = _msg_len(buf, off)
            if length > len(buf) - off:
                break
            msg = bytes(buf[off : off + length])
            # A retransmission may be cut differently from the original, which
            # the segment check misses.
            msg_seq = (start + off) % SEQ_MOD
            if self.emitted.get(msg_seq) == hash(msg):
                self.duplicates += 1
            else:
                self.emitted[msg_seq] = hash(msg)
                out.append(msg)
            self.proven = True
            off += length
        if off < len(buf):
            tail_start = (start + off) % SEQ_MOD
            tail = bytearray(buf[off:])
            next_seq = (start + len(buf)) % SEQ_MOD
            if next_seq in self.orphans:
                tail += self.orphans.pop(next_seq)
                out += self._frame(tail_start, tail)
            else:
                self.open[next_seq] = (tail_start, tail)
        return out

    @property
    def incomplete_messages(self) -> int:
        return len(self.open)

    @property
    def unused_bytes(self) -> int:
        held = sum(len(b) for _, b in self.open.values())
        return self.discarded + held + sum(map(len, self.orphans.values()))
