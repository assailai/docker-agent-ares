"""UDP checks for a Network Assessment (ARES-2635): four services, one exchange each, raw answers.

A TCP connect cannot see a UDP service, and the services an internal assessment most wants to find
on UDP are the ones that hand out information or traffic to anyone who asks: an NTP server that
answers control queries (and monlist, the old amplifier), a BMC that answers IPMI, a UPnP device
that answers SSDP, and an SNMP agent that answers the default community. Each check sends one
small, standard request and reports what came back:

* **ntp** (123): a mode 6 READVAR control request and a mode 7 MON_GETLIST request, both sent at
  once on one socket. The port is open when either mode answers; the detail names which, with the
  daemon's ``version`` and ``system`` variables when READVAR returned them.
* **ipmi** (623): an RMCP / IPMI 1.5 session-less "Get Channel Authentication Capabilities"
  request. The answer says whether IPMI 2.0 is offered and whether anonymous or null-user login is
  enabled. No session is opened and no user name is sent: nothing here goes near RAKP.
* **ssdp** (1900): a unicast ``M-SEARCH`` to the host itself, never to the multicast group, with
  ``ST: ssdp:all`` and ``MX: 1`` and no user agent. The detail is the ``SERVER`` header.
* **snmp** (161): an SNMPv2c GET of sysDescr.0 with the community ``public``. Offering a community
  string is a login attempt, so this check runs ONLY on an intrusive run and refuses otherwise.

A check's result is ``{port, service, state, detail}``: ``open`` when the port answered,
``closed`` when an ICMP port unreachable came back, and ``no_response`` for silence. A reply that
does not read as the protocol asked is still an answer, so the port is ``open`` and the detail says
the reply was not what was expected. Raw outcomes only, as for every survey part: what a result
means for the run is decided by ares.

SSDP is the exception to ``closed``. Many UPnP stacks answer an M-SEARCH from a socket of their
own rather than from port 1900, so the SSDP check listens on an unconnected socket and accepts a
reply from any port of the host. An unconnected socket is never told about an ICMP port
unreachable, so a closed SSDP port reads as ``no_response``.

What may be sent to. Every exchange checks its address with
:func:`agent.dial_guard.forbidden_class` before a socket is opened, so loopback, link-local, cloud
metadata, multicast and broadcast are refused here whatever the caller did; a datagram socket does
not go through :func:`agent.dial_guard.open_vetted`. The callers (the survey and the probe) hold
the address to their own scope rules first. A broadcast address of the agent's own subnet is
refused by the kernel, which will not send to it without ``SO_BROADCAST``.

Nothing identifies the product on the wire. Every request is built here with :mod:`struct`, with a
random transaction id wherever the protocol has one (the NTP control sequence, the IPMI request
sequence, the SNMP request id). NTP mode 7 has none to randomise: ntpd refuses a private-mode
request whose sequence is not zero.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import secrets
import socket
import struct
import time
import unicodedata
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Protocol

from pydantic import BaseModel, ConfigDict

from agent import dial_guard

logger = logging.getLogger("ares.agent.udp_checks")

#: how long one check waits for an answer. Longer than SSDP's MX of one second, which is how long
#: a device may wait before it replies.
UDP_TIMEOUT: Final = 2.0
#: checks in flight at once
UDP_CONCURRENCY: Final = 64
#: the longest detail a result carries (the contract's bound on a reported reason)
MAX_DETAIL: Final = 300
#: replies kept per exchange, and bytes kept per reply. A monlist answer is many datagrams and only
#: the first is read; no reply this module parses comes near the byte bound.
MAX_REPLIES: Final = 16
MAX_REPLY_BYTES: Final = 4_096


class UdpService(StrEnum):
    """The UDP checks this agent runs. The values are the names a request uses."""

    NTP = "ntp"
    IPMI = "ipmi"
    SSDP = "ssdp"
    SNMP = "snmp"


class UdpState(StrEnum):
    """What one check saw. Raw, decided by the socket."""

    OPEN = "open"  # a datagram came back from the port
    CLOSED = "closed"  # an ICMP port unreachable came back
    NO_RESPONSE = "no_response"  # nothing came back in time


PORTS: Final[dict[UdpService, int]] = {
    UdpService.NTP: 123,
    UdpService.IPMI: 623,
    UdpService.SSDP: 1900,
    UdpService.SNMP: 161,
}
#: checks that offer a credential, and so run only on an intrusive run
INTRUSIVE_SERVICES: Final = frozenset({UdpService.SNMP})


class CheckRefused(dial_guard.Refused):
    """This agent will not send the check: the address, or the run, does not allow it."""


class UdpCheckResult(BaseModel):
    """One check's outcome (the contract's ``{port, service, state, detail}``)."""

    model_config = ConfigDict(frozen=True)

    port: int
    service: UdpService
    state: UdpState
    detail: str | None = None


def requested_checks(values: Sequence[UdpService], *, intrusive: bool) -> tuple[UdpService, ...]:
    """The checks a request names, once each in its order, or ValueError for one it may not ask."""
    checks = tuple(dict.fromkeys(values))
    gated = [service for service in checks if service in INTRUSIVE_SERVICES]
    if gated and not intrusive:
        raise ValueError(
            f"{', '.join(gated)} offers a community string, which is sent only on an intrusive run"
        )
    return checks


def clean_detail(text: str | None) -> str | None:
    """Target-supplied text made safe to carry: control characters gone, whitespace collapsed,
    cut to :data:`MAX_DETAIL`. None when nothing is left."""
    if text is None:
        return None
    visible = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in text)
    collapsed = " ".join(visible.split())
    return collapsed[:MAX_DETAIL] or None


# ── one exchange ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Exchange:
    """What came back for one burst of requests to one address and port."""

    replies: tuple[bytes, ...] = ()
    #: an ICMP port unreachable came back (only a connected socket hears one)
    refused: bool = False
    #: why nothing could be sent or heard, when it was not silence or a refusal
    error: str | None = None


def _any_reply(replies: Sequence[bytes]) -> bool:
    return bool(replies)


class _Collector(asyncio.DatagramProtocol):
    """Gathers the replies to one exchange until ``enough`` says so, or an error ends it."""

    def __init__(
        self,
        done: asyncio.Future[None],
        *,
        source: str | None,
        enough: Callable[[Sequence[bytes]], bool],
    ) -> None:
        self.replies: list[bytes] = []
        self.refused = False
        self.error: str | None = None
        self._done = done
        self._source = source
        self._enough = enough

    def datagram_received(self, data: bytes, addr: tuple[str | int, ...]) -> None:
        if self._done.done():
            return
        if self._source is not None and addr[0] != self._source:
            return  # an unconnected socket hears anyone; only the host asked counts
        if len(self.replies) < MAX_REPLIES:
            self.replies.append(bytes(data[:MAX_REPLY_BYTES]))
        if self._enough(self.replies):
            self._done.set_result(None)

    def error_received(self, exc: Exception) -> None:
        if self._done.done():
            return
        if isinstance(exc, ConnectionRefusedError):
            self.refused = True  # ICMP port unreachable, on a connected socket
        else:
            self.error = str(exc) or type(exc).__name__
        self._done.set_result(None)

    def connection_lost(self, exc: Exception | None) -> None:
        if not self._done.done():
            self._done.set_result(None)


async def _open_datagram(
    factory: Callable[[], asyncio.DatagramProtocol], *, remote: tuple[str, int] | None
) -> asyncio.DatagramTransport:
    """A UDP socket: connected to ``remote``, or unconnected on an ephemeral port when None."""
    loop = asyncio.get_running_loop()
    if remote is None:
        transport, _ = await loop.create_datagram_endpoint(
            factory, local_addr=("0.0.0.0", 0), family=socket.AF_INET
        )
    else:
        transport, _ = await loop.create_datagram_endpoint(
            factory, remote_addr=remote, family=socket.AF_INET
        )
    return transport


def destination(ip: str) -> str:
    """The IPv4 literal a check may be sent to, or :class:`CheckRefused` saying why not."""
    reason = dial_guard.forbidden_class(ip)
    if reason is not None:
        raise CheckRefused(dial_guard.literal_refusal(ip, reason))
    parsed = dial_guard.canonical_address(ip)
    if not isinstance(parsed, ipaddress.IPv4Address):
        raise CheckRefused(f"{ip} is not an IPv4 address; UDP checks are IPv4 only")
    return str(parsed)


async def exchange(
    ip: str,
    port: int,
    requests: Sequence[bytes],
    *,
    timeout: float,
    enough: Callable[[Sequence[bytes]], bool] = _any_reply,
    any_source_port: bool = False,
) -> Exchange:
    """Send ``requests`` to ``ip:port`` from one socket and gather what comes back.

    Single-shot, like the NetBIOS node-status query in :mod:`agent.identify`: nothing is retried,
    so a filtered port costs one ``timeout``. The wait ends early once ``enough(replies)`` holds or
    an error arrives. A connected socket hears only ``ip:port`` and is told about an ICMP port
    unreachable; ``any_source_port`` uses an unconnected socket that hears any port of ``ip`` and
    is told about neither (see the module docstring on SSDP).
    """
    address = destination(ip)
    loop = asyncio.get_running_loop()
    done: asyncio.Future[None] = loop.create_future()
    collector = _Collector(done, source=address if any_source_port else None, enough=enough)
    remote = None if any_source_port else (address, port)
    try:
        transport = await asyncio.wait_for(
            _open_datagram(lambda: collector, remote=remote), timeout=timeout
        )
    except (OSError, TimeoutError) as exc:
        return Exchange(error=f"the agent could not open a socket: {exc or type(exc).__name__}")
    try:
        for request in requests:
            if any_source_port:
                transport.sendto(request, (address, port))
            else:
                transport.sendto(request)
        await asyncio.wait({done}, timeout=timeout)
    finally:
        transport.close()
    if not done.done():
        done.cancel()
    return Exchange(
        replies=tuple(collector.replies), refused=collector.refused, error=collector.error
    )


def settle(
    service: UdpService, answer: Exchange, describe: Callable[[Sequence[bytes]], str | None]
) -> UdpCheckResult:
    """One check's result from its exchange. ``describe`` reads the replies, and a reply it
    cannot read is reported as an answer that was not the protocol asked for."""
    port = PORTS[service]
    if answer.replies:
        try:
            detail = describe(answer.replies)
        except (IndexError, ValueError, struct.error, UnicodeError):
            detail = f"answered, but the reply could not be read as {service}"
        return UdpCheckResult(
            port=port, service=service, state=UdpState.OPEN, detail=clean_detail(detail)
        )
    if answer.refused:
        return UdpCheckResult(port=port, service=service, state=UdpState.CLOSED)
    return UdpCheckResult(
        port=port,
        service=service,
        state=UdpState.NO_RESPONSE,
        detail=clean_detail(answer.error),
    )


# ── ntp: mode 6 READVAR and mode 7 MON_GETLIST ───────────────────────────────────────────────

_NTP_CONTROL_MODE: Final = 6
_NTP_PRIVATE_MODE: Final = 7
#: mode 7, implementation 3 (XNTPD), request 42 (MON_GETLIST_1), no items. The sequence must be
#: zero (ntpd answers a non-zero one with a format error), so this request is the same every time.
NTP_MONLIST_REQUEST: Final = struct.pack(">BBBBHH", 0x17, 0x00, 3, 42, 0, 0)


def build_ntp_readvar(sequence: int | None = None) -> bytes:
    """A mode 6 READVAR request for the system variables (association 0), version 2.

    The sequence is random unless one is given; nothing reads it back, since the reply is matched
    by its socket.
    """
    if sequence is None:
        sequence = secrets.randbelow(0x10000)
    # LI 0, VN 2, mode 6; opcode 2 (READVAR); status, association, offset and count all zero
    return struct.pack(">BBHHHHH", 0x16, 0x02, sequence, 0, 0, 0, 0)


def _ntp_mode(data: bytes) -> int | None:
    return data[0] & 0x07 if data else None


def _ntp_var(text: str, name: str) -> str | None:
    """One ``name=value`` from a READVAR variable list, quoted or not."""
    quoted = re.search(rf'(?:^|[,\s]){name}="([^"]*)"', text)
    if quoted:
        return quoted.group(1)
    bare = re.search(rf"(?:^|[,\s]){name}=([^,\r\n]*)", text)
    return bare.group(1).strip() if bare else None


@dataclass(frozen=True, slots=True)
class NtpControlReply:
    """A mode 6 response, and the two variables worth reporting from it."""

    error: bool
    version: str | None
    system: str | None


@dataclass(frozen=True, slots=True)
class NtpPrivateReply:
    """A mode 7 response: its error code and how many items its first datagram carries."""

    error: int
    items: int


def parse_ntp_control(data: bytes) -> NtpControlReply | None:
    """A mode 6 response, or None when ``data`` is not one."""
    if len(data) < 12 or _ntp_mode(data) != _NTP_CONTROL_MODE or not data[1] & 0x80:
        return None
    count = int.from_bytes(data[10:12], "big")
    text = data[12 : 12 + count].decode("ascii", "replace")
    return NtpControlReply(
        error=bool(data[1] & 0x40),
        version=_ntp_var(text, "version"),
        system=_ntp_var(text, "system"),
    )


def parse_ntp_private(data: bytes) -> NtpPrivateReply | None:
    """A mode 7 response, or None when ``data`` is not one."""
    if len(data) < 8 or _ntp_mode(data) != _NTP_PRIVATE_MODE or not data[0] & 0x80:
        return None
    err_items = int.from_bytes(data[4:6], "big")
    return NtpPrivateReply(error=err_items >> 12, items=err_items & 0x0FFF)


def _both_ntp_modes(replies: Sequence[bytes]) -> bool:
    modes = {_ntp_mode(reply) for reply in replies}
    return {_NTP_CONTROL_MODE, _NTP_PRIVATE_MODE} <= modes


def describe_ntp(replies: Sequence[bytes]) -> str:
    """Which modes answered, with the daemon's version and system when READVAR named them."""
    control = next((r for r in map(parse_ntp_control, replies) if r is not None), None)
    private = next((r for r in map(parse_ntp_private, replies) if r is not None), None)
    parts: list[str] = []
    if control is not None:
        part = "mode 6 READVAR answered" + (" with an error" if control.error else "")
        named = [
            f"{label}={value}"
            for label, value in (("version", control.version), ("system", control.system))
            if value
        ]
        parts.append(f"{part} ({', '.join(named)})" if named else part)
    if private is not None:
        if private.error:
            parts.append(f"mode 7 MON_GETLIST refused (error {private.error})")
        elif private.items:
            noun = "entry" if private.items == 1 else "entries"
            parts.append(f"mode 7 MON_GETLIST returned {private.items} {noun}")
        else:
            parts.append("mode 7 MON_GETLIST answered with no entries")
    return "; ".join(parts) or "answered, but not with an NTP mode 6 or mode 7 reply"


async def check_ntp(ip: str, *, timeout: float = UDP_TIMEOUT) -> UdpCheckResult:
    requests = (build_ntp_readvar(), NTP_MONLIST_REQUEST)
    answer = await exchange(
        ip, PORTS[UdpService.NTP], requests, timeout=timeout, enough=_both_ntp_modes
    )
    return settle(UdpService.NTP, answer, describe_ntp)


# ── ipmi: Get Channel Authentication Capabilities, session-less ──────────────────────────────

_IPMI_BMC_ADDRESS: Final = 0x20
_IPMI_CONSOLE_ADDRESS: Final = 0x81
_IPMI_NETFN_APP_REQUEST: Final = 0x06
_IPMI_NETFN_APP_RESPONSE: Final = 0x07
_IPMI_GET_CHANNEL_AUTH_CAPS: Final = 0x38
#: RMCP version 6, reserved, sequence 0xFF (no RMCP ACK wanted), class 7 (IPMI)
_RMCP_HEADER: Final = bytes([0x06, 0x00, 0xFF, 0x07])
#: session authentication types that carry a 16-byte auth code in an IPMI 1.5 session header
_IPMI_AUTH_CODE_TYPES: Final = frozenset({0x01, 0x02, 0x04, 0x05})
_IPMI_AUTH_TYPE_NAMES: Final = ((0x01, "none"), (0x02, "MD2"), (0x04, "MD5"), (0x10, "password"))


def _ipmi_checksum(data: bytes) -> int:
    return -sum(data) & 0xFF


def build_ipmi_auth_caps(sequence: int | None = None) -> bytes:
    """RMCP + IPMI 1.5 session-less Get Channel Authentication Capabilities.

    Asks about the current channel (0x0E) with the IPMI 2.0 extended data bit set, at the
    Administrator privilege level, which is what tells whether anonymous or null-user login would
    be accepted there. Session id and sequence are zero: no session exists or is opened. The
    6-bit request sequence is random unless one is given.
    """
    if sequence is None:
        sequence = secrets.randbelow(64)
    header = bytes([_IPMI_BMC_ADDRESS, _IPMI_NETFN_APP_REQUEST << 2])
    body = bytes(
        [_IPMI_CONSOLE_ADDRESS, (sequence & 0x3F) << 2, _IPMI_GET_CHANNEL_AUTH_CAPS, 0x8E, 0x04]
    )
    message = header + bytes([_ipmi_checksum(header)]) + body + bytes([_ipmi_checksum(body)])
    session = bytes(9)  # auth type none, session sequence 0, session id 0
    return _RMCP_HEADER + session + bytes([len(message)]) + message


@dataclass(frozen=True, slots=True)
class IpmiReply:
    """What a Get Channel Authentication Capabilities response says."""

    completion: int
    ipmi20: bool = False
    anonymous: bool = False
    null_users: bool = False
    auth_types: tuple[str, ...] = ()


def parse_ipmi_auth_caps(data: bytes) -> IpmiReply | None:
    """A Get Channel Authentication Capabilities response, or None when ``data`` is not one."""
    if len(data) < 14 or data[0] != 0x06 or data[3] & 0x1F != 0x07:
        return None
    auth_type = data[4]
    offset = 4 + 9
    if auth_type in _IPMI_AUTH_CODE_TYPES:
        offset += 16
    elif auth_type != 0x00:
        return None  # an RMCP+ header, which is no answer to an IPMI 1.5 request
    if len(data) <= offset:
        return None
    length = data[offset]
    message = data[offset + 1 : offset + 1 + length]
    if length < 8 or len(message) != length:
        return None
    if sum(message[:3]) & 0xFF or sum(message[3:]) & 0xFF:
        return None  # either checksum is wrong
    if message[1] >> 2 != _IPMI_NETFN_APP_RESPONSE or message[5] != _IPMI_GET_CHANNEL_AUTH_CAPS:
        return None
    completion = message[6]
    if completion != 0x00:
        return IpmiReply(completion=completion)
    if length < 7 + 4 + 1:
        return None  # a success with no capabilities in it
    support, status, extended = message[8], message[9], message[10]
    return IpmiReply(
        completion=completion,
        ipmi20=bool(support & 0x80) and bool(extended & 0x02),
        anonymous=bool(status & 0x01),
        null_users=bool(status & 0x02),
        auth_types=tuple(name for bit, name in _IPMI_AUTH_TYPE_NAMES if support & bit),
    )


def describe_ipmi(replies: Sequence[bytes]) -> str:
    reply = next((r for r in map(parse_ipmi_auth_caps, replies) if r is not None), None)
    if reply is None:
        return "answered, but not with an IPMI reply"
    if reply.completion:
        return f"IPMI answered with completion code 0x{reply.completion:02x}"
    parts = [
        "IPMI 2.0 supported" if reply.ipmi20 else "IPMI 1.5 only",
        f"anonymous login {'enabled' if reply.anonymous else 'disabled'}",
        f"null user names {'enabled' if reply.null_users else 'disabled'}",
    ]
    if reply.auth_types:
        parts.append(f"auth types {', '.join(reply.auth_types)}")
    return "; ".join(parts)


async def check_ipmi(ip: str, *, timeout: float = UDP_TIMEOUT) -> UdpCheckResult:
    answer = await exchange(
        ip, PORTS[UdpService.IPMI], (build_ipmi_auth_caps(),), timeout=timeout
    )
    return settle(UdpService.IPMI, answer, describe_ipmi)


# ── ssdp: unicast M-SEARCH ───────────────────────────────────────────────────────────────────


def build_ssdp_msearch(ip: str) -> bytes:
    """A unicast M-SEARCH for every service the host offers. No USER-AGENT: the header is
    optional and would name the client. ``ip`` is checked as an IPv4 literal before it is
    written into the HOST header."""
    address = ipaddress.IPv4Address(ip)
    return (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {address}:{PORTS[UdpService.SSDP]}\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")


def describe_ssdp(replies: Sequence[bytes]) -> str | None:
    """The first reply's SERVER header, or None when an HTTP reply has none."""
    for reply in replies:
        lines = reply.decode("latin-1").split("\r\n")
        if not lines[0].upper().startswith("HTTP/1."):
            continue
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep and name.strip().lower() == "server":
                return value.strip()
        return None
    return "answered, but not with an HTTP response"


async def check_ssdp(ip: str, *, timeout: float = UDP_TIMEOUT) -> UdpCheckResult:
    address = destination(ip)
    answer = await exchange(
        address,
        PORTS[UdpService.SSDP],
        (build_ssdp_msearch(address),),
        timeout=timeout,
        any_source_port=True,
    )
    return settle(UdpService.SSDP, answer, describe_ssdp)


# ── snmp: v2c GET sysDescr.0, community public, intrusive runs only ──────────────────────────

SYS_DESCR_OID: Final = (1, 3, 6, 1, 2, 1, 1, 1, 0)
_SNMP_COMMUNITY: Final = b"public"
_SNMP_VERSION_2C: Final = 1
_BER_INTEGER, _BER_OCTETS, _BER_NULL, _BER_OID, _BER_SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
_SNMP_GET, _SNMP_RESPONSE = 0xA0, 0xA2
#: noSuchObject, noSuchInstance, endOfMibView: a v2c agent's "no such value"
_SNMP_NO_VALUE: Final = frozenset({0x80, 0x81, 0x82})


def _tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        return bytes([tag, length]) + content
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(encoded)]) + encoded + content


def _ber_int(value: int) -> bytes:
    """A non-negative INTEGER, in the fewest octets that keep it positive."""
    return _tlv(_BER_INTEGER, value.to_bytes((value.bit_length() + 8) // 8, "big"))


def _ber_oid(arcs: Sequence[int]) -> bytes:
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return _tlv(_BER_OID, bytes(out))


def build_snmp_get_sysdescr(request_id: int | None = None) -> bytes:
    """An SNMPv2c GetRequest for sysDescr.0 with the community ``public``.

    The request id is random unless one is given (1 to 2**31 - 1, so it always encodes as a
    positive INTEGER).
    """
    if request_id is None:
        request_id = 1 + secrets.randbelow(0x7FFF_FFFF)
    varbind = _tlv(_BER_SEQUENCE, _ber_oid(SYS_DESCR_OID) + _tlv(_BER_NULL, b""))
    pdu = _tlv(
        _SNMP_GET, _ber_int(request_id) + _ber_int(0) + _ber_int(0) + _tlv(_BER_SEQUENCE, varbind)
    )
    return _tlv(
        _BER_SEQUENCE, _ber_int(_SNMP_VERSION_2C) + _tlv(_BER_OCTETS, _SNMP_COMMUNITY) + pdu
    )


def _read_tlv(data: bytes, offset: int, *, tag: int | None = None) -> tuple[int, bytes, int]:
    """(tag, content, offset after it) at ``offset``, or ValueError when it is not one TLV."""
    if offset + 2 > len(data):
        raise ValueError("truncated")
    found, length = data[offset], data[offset + 1]
    offset += 2
    if found & 0x1F == 0x1F:
        raise ValueError("multi-octet tag")
    if length & 0x80:
        count = length & 0x7F
        if not 1 <= count <= 4 or offset + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError("truncated")
    if tag is not None and found != tag:
        raise ValueError(f"expected tag 0x{tag:02x}, got 0x{found:02x}")
    return found, data[offset:end], end


def _ber_value(content: bytes) -> int:
    return int.from_bytes(content, "big", signed=True)


@dataclass(frozen=True, slots=True)
class SnmpReply:
    """The parts of a GetResponse this check reads."""

    request_id: int
    error_status: int
    value_tag: int
    value: bytes


def parse_snmp_response(data: bytes) -> SnmpReply | None:
    """The first varbind of a GetResponse, or None when ``data`` is not one."""
    try:
        _, message, _ = _read_tlv(data, 0, tag=_BER_SEQUENCE)
        _, _, offset = _read_tlv(message, 0, tag=_BER_INTEGER)  # version
        _, _, offset = _read_tlv(message, offset, tag=_BER_OCTETS)  # community
        _, pdu, _ = _read_tlv(message, offset, tag=_SNMP_RESPONSE)
        _, request_id, offset = _read_tlv(pdu, 0, tag=_BER_INTEGER)
        _, error_status, offset = _read_tlv(pdu, offset, tag=_BER_INTEGER)
        _, _, offset = _read_tlv(pdu, offset, tag=_BER_INTEGER)  # error index
        _, varbinds, _ = _read_tlv(pdu, offset, tag=_BER_SEQUENCE)
        _, varbind, _ = _read_tlv(varbinds, 0, tag=_BER_SEQUENCE)
        _, _, offset = _read_tlv(varbind, 0, tag=_BER_OID)
        value_tag, value, _ = _read_tlv(varbind, offset)
    except ValueError:
        return None
    return SnmpReply(
        request_id=_ber_value(request_id),
        error_status=_ber_value(error_status),
        value_tag=value_tag,
        value=value,
    )


def describe_snmp(replies: Sequence[bytes], *, request_id: int) -> str:
    reply = next((r for r in map(parse_snmp_response, replies) if r is not None), None)
    if reply is None:
        return "answered, but not with an SNMP reply"
    if reply.request_id != request_id:
        return "answered, but not to this request"
    if reply.error_status:
        return f"SNMP answered with error-status {reply.error_status}"
    if reply.value_tag in _SNMP_NO_VALUE:
        return "SNMP answered, but has no sysDescr.0"
    if reply.value_tag != _BER_OCTETS:
        return "SNMP answered with a sysDescr.0 that is not text"
    return reply.value.decode("utf-8", "replace")


async def check_snmp(ip: str, *, intrusive: bool, timeout: float = UDP_TIMEOUT) -> UdpCheckResult:
    if not intrusive:
        raise CheckRefused(
            "snmp offers the community string public, which is sent only on an intrusive run"
        )
    request_id = 1 + secrets.randbelow(0x7FFF_FFFF)
    answer = await exchange(
        ip, PORTS[UdpService.SNMP], (build_snmp_get_sysdescr(request_id),), timeout=timeout
    )
    return settle(
        UdpService.SNMP, answer, lambda replies: describe_snmp(replies, request_id=request_id)
    )


# ── running checks ───────────────────────────────────────────────────────────────────────────


class Check(Protocol):
    """How one check is run (:func:`run_check` is one), so tests can stand in for the network."""

    def __call__(
        self, ip: str, service: UdpService, *, intrusive: bool, timeout: float
    ) -> Awaitable[UdpCheckResult]: ...


async def run_check(
    ip: str, service: UdpService, *, intrusive: bool, timeout: float = UDP_TIMEOUT
) -> UdpCheckResult:
    """Run one check on ``ip``. Raises :class:`CheckRefused` before anything is sent when the
    address, or the run, does not allow it."""
    if service is UdpService.NTP:
        return await check_ntp(ip, timeout=timeout)
    if service is UdpService.IPMI:
        return await check_ipmi(ip, timeout=timeout)
    if service is UdpService.SSDP:
        return await check_ssdp(ip, timeout=timeout)
    return await check_snmp(ip, intrusive=intrusive, timeout=timeout)


async def run_checks(
    jobs: Sequence[tuple[str, UdpService]],
    *,
    intrusive: bool,
    deadline: float,
    timeout: float = UDP_TIMEOUT,
    concurrency: int = UDP_CONCURRENCY,
    clock: Callable[[], float] = time.monotonic,
    check: Check = run_check,
    on_progress: Callable[[int, int], None] | None = None,
) -> tuple[list[UdpCheckResult | None], bool]:
    """Every ``(ip, service)`` job's result, in job order, and whether every job ran.

    Jobs share one pool of ``concurrency`` workers and start in the order given, so a caller puts
    first what it most wants done when the deadline cuts the list short. A job starts only while a
    full ``timeout`` still fits before ``deadline``: a shortened wait would report silence it did
    not wait out. A job that is not run, or that this agent refused, is None.
    ``on_progress(done, total)`` is told as jobs finish.
    """
    results: list[UdpCheckResult | None] = [None] * len(jobs)
    queue = iter(range(len(jobs)))
    finished = 0
    cut = False

    async def worker() -> None:
        nonlocal cut, finished
        # one shared iterator: next() never awaits, so no two workers take the same job
        for index in queue:
            if deadline - clock() < timeout:
                cut = True
                return
            ip, service = jobs[index]
            try:
                results[index] = await check(ip, service, intrusive=intrusive, timeout=timeout)
            except dial_guard.Refused as exc:
                logger.warning("Did not send the %s check to %s: %s", service, ip, exc)
            finished += 1
            if on_progress is not None:
                on_progress(finished, len(jobs))

    if jobs:
        await asyncio.gather(*(worker() for _ in range(min(len(jobs), max(1, concurrency)))))
    if cut:
        done = sum(result is not None for result in results)
        logger.warning(
            "UDP checks ran out of time after %d of %d check(s); the rest were not sent.",
            done,
            len(jobs),
        )
    return results, not cut
