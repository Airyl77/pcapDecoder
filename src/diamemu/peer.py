"""A Diameter peer connection over TCP (RFC 6733), shared by client and server.

The peer answers the base protocol itself (CER, DWR, DPR) and hands any other
request to a handler. Requests it sends are matched to answers by Hop-by-Hop
Identifier.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import socket
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field

from .codec import FLAG_ERROR, FLAG_REQUEST, Message, encode_message, parse_message
from .codec.wire import HEADER_LEN
from .dictionary import Dictionary
from .messages import (
    RESULT_COMMAND_UNSUPPORTED,
    RESULT_NO_COMMON_APPLICATION,
    RESULT_SUCCESS,
    answer_flags,
    avp,
    build,
    result_code,
    value,
)

log = logging.getLogger(__name__)

CMD_CAPABILITIES_EXCHANGE = 257
CMD_DEVICE_WATCHDOG = 280
CMD_DISCONNECT_PEER = 282
RELAY_APPLICATION = 0xFFFFFFFF
DISCONNECT_CAUSE_REBOOTING = 0

Handler = Callable[["Peer", Message], Awaitable[Message | None]]


@dataclass
class Identity:
    origin_host: str
    origin_realm: str
    host_ip: str = "auto"  # "auto" uses the local address of the connection
    vendor_id: int = 0
    product_name: str = "diamemu"
    auth_application_ids: list[int] = field(default_factory=lambda: [4])


class CapabilitiesError(Exception):
    pass


class Peer:
    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        dictionary: Dictionary,
        identity: Identity,
        handler: Handler | None = None,
    ) -> None:
        self.reader, self.writer = reader, writer
        self.dictionary = dictionary
        self.identity = identity
        self.handler = handler
        self.remote_host: str | None = None
        self.cea: Message | None = None
        self.closed = asyncio.Event()
        self._pending: dict[int, asyncio.Future] = {}
        self._tasks: set[asyncio.Task] = set()
        self._hbh = random.getrandbits(32)
        # RFC 6733 6.3: high 12 bits from the clock, low 20 bits a counter
        self._e2e = ((int(time.time()) & 0xFFF) << 20) | random.getrandbits(20)
        self._last_rx = time.monotonic()

    # ---- sending -------------------------------------------------------

    def _next_ids(self) -> tuple[int, int]:
        self._hbh = (self._hbh + 1) & 0xFFFFFFFF
        self._e2e = (self._e2e & 0xFFF00000) | ((self._e2e + 1) & 0xFFFFF)
        return self._hbh, self._e2e

    async def send(self, msg: Message) -> None:
        if self.closed.is_set():
            raise ConnectionError("peer connection is closed")
        self.writer.write(encode_message(msg))
        await self.writer.drain()

    async def request(self, msg: Message, timeout: float = 5.0) -> Message:
        """Send a request with fresh identifiers and wait for its answer."""
        msg.flags |= FLAG_REQUEST
        msg.hop_by_hop, msg.end_to_end = self._next_ids()
        future = asyncio.get_running_loop().create_future()
        self._pending[msg.hop_by_hop] = future
        try:
            await self.send(msg)
            return await asyncio.wait_for(future, timeout)
        finally:
            self._pending.pop(msg.hop_by_hop, None)

    def answer(self, req: Message, code: int, avps: Sequence[dict] = ()) -> Message:
        """An answer to req carrying Session-Id (if any), Result-Code and our identity."""
        out = []
        session = value(req, self.dictionary, "Session-Id")
        if session is not None:
            out.append(avp("Session-Id", session))
        out += [
            avp("Result-Code", code),
            avp("Origin-Host", self.identity.origin_host),
            avp("Origin-Realm", self.identity.origin_realm),
            *avps,
        ]
        msg = build(self.dictionary, req.command_code, req.application_id, out, request=False)
        msg.flags = answer_flags(req)
        msg.hop_by_hop, msg.end_to_end = req.hop_by_hop, req.end_to_end
        return msg

    # ---- base protocol -------------------------------------------------

    def _capabilities_avps(self) -> list[dict]:
        ident = self.identity
        avps = [
            avp("Origin-Host", ident.origin_host),
            avp("Origin-Realm", ident.origin_realm),
            avp("Host-IP-Address", self._host_ip()),
            avp("Vendor-Id", ident.vendor_id),
            avp("Product-Name", ident.product_name),
        ]
        avps += [avp("Auth-Application-Id", a) for a in ident.auth_application_ids]
        return avps

    def _host_ip(self) -> str:
        if self.identity.host_ip != "auto":
            return self.identity.host_ip
        return self.writer.get_extra_info("sockname")[0]

    async def capabilities_exchange(self, timeout: float = 5.0) -> None:
        cer = build(
            self.dictionary, CMD_CAPABILITIES_EXCHANGE, 0, self._capabilities_avps(), request=True
        )
        cea = self.cea = await self.request(cer, timeout)
        code = result_code(cea, self.dictionary)
        if code != RESULT_SUCCESS:
            raise CapabilitiesError(f"CEA Result-Code {code}")
        self.remote_host = value(cea, self.dictionary, "Origin-Host")

    def _offered_applications(self, cer: Message) -> set[int]:
        codes = {
            self.dictionary.require(n).code for n in ("Auth-Application-Id", "Acct-Application-Id")
        }
        vsai = self.dictionary.require("Vendor-Specific-Application-Id").code
        offered = set()
        for a in cer.avps:
            for leaf in a.children if a.code == vsai and a.children else [a]:
                if leaf.code in codes and not leaf.vendor_id and len(leaf.data) == 4:
                    offered.add(int.from_bytes(leaf.data, "big"))
        return offered

    def _answer_cer(self, cer: Message) -> Message:
        self.remote_host = value(cer, self.dictionary, "Origin-Host")
        offered = self._offered_applications(cer)
        ours = set(self.identity.auth_application_ids)
        common = bool(offered & ours) or RELAY_APPLICATION in offered | ours
        code = RESULT_SUCCESS if common else RESULT_NO_COMMON_APPLICATION
        ans = self.answer(cer, code)
        ans.avps += build(
            self.dictionary,
            CMD_CAPABILITIES_EXCHANGE,
            0,
            self._capabilities_avps()[2:],
            request=False,
        ).avps
        return ans

    async def _handle_request(self, req: Message) -> None:
        try:
            if req.command_code == CMD_CAPABILITIES_EXCHANGE:
                ans = self._answer_cer(req)
            elif req.command_code == CMD_DEVICE_WATCHDOG:
                ans = self.answer(req, RESULT_SUCCESS)
            elif req.command_code == CMD_DISCONNECT_PEER:
                await self.send(self.answer(req, RESULT_SUCCESS))
                await self._shutdown()
                return
            elif self.handler is None:
                ans = self.answer(req, RESULT_COMMAND_UNSUPPORTED)
                ans.flags |= FLAG_ERROR
            else:
                ans = await self.handler(self, req)
            if ans is not None:
                await self.send(ans)
        except ConnectionError:
            pass
        except Exception:
            log.exception("failed to handle request %d", req.command_code)

    # ---- receiving -----------------------------------------------------

    async def serve(self) -> None:
        """Read messages until the connection closes."""
        try:
            while True:
                head = await self.reader.readexactly(4)
                length = int.from_bytes(head[1:4], "big")
                if head[0] != 1 or length < HEADER_LEN:
                    raise ConnectionError(f"bad Diameter header {head.hex()}")
                data = head + await self.reader.readexactly(length - 4)
                self._last_rx = time.monotonic()
                msg = parse_message(data, self.dictionary.is_grouped)
                if msg.is_request:
                    self._spawn(self._handle_request(msg))
                else:
                    future = self._pending.get(msg.hop_by_hop)
                    if future is not None and not future.done():
                        future.set_result(msg)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            log.debug("connection closed: %s", exc)
        finally:
            await self._shutdown()

    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def watchdog(self, interval: float = 30.0) -> None:
        """Send DWR when the link has been idle for interval; drop it if unanswered."""
        while not self.closed.is_set():
            await asyncio.sleep(interval / 2)
            if time.monotonic() - self._last_rx < interval:
                continue
            dwr = build(
                self.dictionary,
                CMD_DEVICE_WATCHDOG,
                0,
                [
                    avp("Origin-Host", self.identity.origin_host),
                    avp("Origin-Realm", self.identity.origin_realm),
                ],
                request=True,
            )
            try:
                await self.request(dwr, interval)
            except (TimeoutError, ConnectionError):
                log.warning("watchdog to %s failed, closing", self.remote_host)
                await self._shutdown()

    async def close(self, timeout: float = 2.0) -> None:
        """Disconnect politely with DPR, then close."""
        if self.closed.is_set():
            return
        dpr = build(
            self.dictionary,
            CMD_DISCONNECT_PEER,
            0,
            [
                avp("Origin-Host", self.identity.origin_host),
                avp("Origin-Realm", self.identity.origin_realm),
                avp("Disconnect-Cause", DISCONNECT_CAUSE_REBOOTING),
            ],
            request=True,
        )
        with contextlib.suppress(TimeoutError, ConnectionError):
            await self.request(dpr, timeout)
        await self._shutdown()

    async def _shutdown(self) -> None:
        if self.closed.is_set():
            return
        self.closed.set()
        for future in self._pending.values():
            if not future.done():
                future.set_exception(ConnectionError("peer connection closed"))
        self.writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await self.writer.wait_closed()


async def connect(
    host: str,
    port: int,
    dictionary: Dictionary,
    identity: Identity,
    handler: Handler | None = None,
    watchdog_interval: float = 30.0,
    timeout: float = 5.0,
    local_host: str = "",
    local_port: int = 0,
) -> Peer:
    """Open a connection and complete the capabilities exchange.

    local_port pins the source port, which some peers require. The address is
    reusable so a quick reconnect isn't refused while the old one is in TIME_WAIT.
    """
    try:
        reader, writer = await asyncio.wait_for(_open(host, port, local_host, local_port), timeout)
    except TimeoutError:
        raise TimeoutError(
            f"TCP connect to {host}:{port} got no answer within {timeout:g}s"
        ) from None
    peer = Peer(reader, writer, dictionary, identity, handler)
    peer._spawn(peer.serve())
    try:
        await peer.capabilities_exchange(timeout)
    except TimeoutError:
        await peer._shutdown()
        raise TimeoutError(f"TCP connected, but no CEA within {timeout:g}s after our CER") from None
    except ConnectionError as exc:
        await peer._shutdown()
        raise ConnectionError(
            f"TCP connected, but the peer closed it after our CER ({exc})"
        ) from None
    except BaseException:
        await peer._shutdown()
        raise
    peer._spawn(peer.watchdog(watchdog_interval))
    return peer


async def _open(host: str, port: int, local_host: str, local_port: int):
    if not local_host and not local_port:
        return await asyncio.open_connection(host, port)
    family, kind, proto, _, addr = (
        await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    )[0]
    sock = socket.socket(family, kind, proto)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((local_host, local_port))
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, addr)
    except BaseException:
        sock.close()
        raise
    return await asyncio.open_connection(sock=sock)


async def serve(
    host: str,
    port: int,
    dictionary: Dictionary,
    identity: Identity,
    handler: Handler | None = None,
    on_connect: Callable[[Peer], None] | None = None,
) -> asyncio.Server:
    """Listen for peers; each connection gets its own Peer."""

    async def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = Peer(reader, writer, dictionary, identity, handler)
        if on_connect:
            on_connect(peer)
        await peer.serve()

    return await asyncio.start_server(accept, host, port)


__all__ = ["CapabilitiesError", "Identity", "Peer", "connect", "serve"]
