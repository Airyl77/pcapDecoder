"""An in-process OCS stand-in for replay tests, plus a pcap writer for what it got."""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass, field
from pathlib import Path

from diamemu.codec import Message, encode_message
from diamemu.dictionary import Dictionary
from diamemu.messages import RESULT_SUCCESS, avp, value
from diamemu.peer import Identity, Peer, serve


@dataclass
class FakeOcs:
    dictionary: Dictionary
    identity: Identity = field(default_factory=lambda: Identity("ocs.test", "test"))
    silent_for: set[int] = field(default_factory=set)  # CC-Request-Types left unanswered
    received: list[tuple[str | None, Message]] = field(default_factory=list)  # (peer host, msg)
    peers: list[Peer] = field(default_factory=list)
    server: asyncio.Server | None = None

    async def handle(self, peer: Peer, req: Message) -> Message | None:
        self.received.append((peer.remote_host, req))
        req_type = value(req, self.dictionary, "CC-Request-Type")
        if req_type in self.silent_for:
            return None
        return peer.answer(
            req,
            RESULT_SUCCESS,
            [
                avp("Auth-Application-Id", 4),
                avp("CC-Request-Type", req_type),
                avp("CC-Request-Number", value(req, self.dictionary, "CC-Request-Number")),
            ],
        )

    async def start(self) -> int:
        self.server = await serve(
            "127.0.0.1",
            0,
            self.dictionary,
            self.identity,
            self.handle,
            on_connect=self.peers.append,
        )
        return self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        for p in self.peers:
            await p._shutdown()
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


def write_pcap(path: Path, messages: list[Message]) -> None:
    """Wrap each message in its own IPv4/TCP packet to 3868 (linktype raw IP)."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    seq = 1
    for i, msg in enumerate(messages):
        data = encode_message(msg)
        tcp = struct.pack(">HHIIBBHHH", 40000, 3868, seq, 1, 0x50, 0x18, 65535, 0, 0)
        seq += len(data)
        total = 20 + len(tcp) + len(data)
        ip = struct.pack(
            ">BBHHHBBH4s4s",
            0x45,
            0,
            total,
            i,
            0x4000,
            64,
            6,
            0,
            bytes([127, 0, 0, 1]),
            bytes([127, 0, 0, 2]),
        )
        pkt = ip + tcp + data
        out += struct.pack("<IIII", 1000 + i, 0, len(pkt), len(pkt)) + pkt
    path.write_bytes(out)
