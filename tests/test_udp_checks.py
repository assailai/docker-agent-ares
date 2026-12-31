"""UDP checks (ARES-2635): the packets on the wire, how replies read, and what is never sent.

Nothing here opens a real socket. An autouse fixture replaces ``udp_checks._open_datagram`` with one
that fails the test, and the tests that exchange datagrams install a fake network that answers per
address and port, the way a connected or unconnected UDP socket would hear it. The reply fixtures
are captured-style byte strings assembled by hand, not by the module under test.
"""

from __future__ import annotations

import asyncio
import errno
from collections.abc import Callable
from dataclasses import dataclass, field

import pytest

from agent import udp_checks
from agent.udp_checks import (
    MAX_DETAIL,
    NTP_MONLIST_REQUEST,
    CheckRefused,
    Exchange,
    UdpCheckResult,
    UdpService,
    UdpState,
    build_ipmi_auth_caps,
    build_ntp_readvar,
    build_snmp_get_sysdescr,
    build_ssdp_msearch,
    clean_detail,
    describe_ipmi,
    describe_ntp,
    describe_snmp,
    describe_ssdp,
    requested_checks,
    run_check,
    run_checks,
    settle,
)

# --- reply fixtures ---------------------------------------------------------------------------

#: ntpd 4.2.8 answering READVAR: version, processor, system, leap, stratum
NTP_MODE6 = bytes.fromhex(
    "16821234061800000000008a76657273696f6e3d226e74706420342e322e3870313540312e333732382d6f2057"
    "6564205365702032332031313a34363a333820555443203230323020283129222c2070726f636573736f723d2278"
    "38365f3634222c2073797374656d3d224c696e75782f352e31352e302d39312d67656e65726963222c206c656170"
    "3d302c207374726174756d3d32"
)
#: the first datagram of a monlist answer: response, more to come, 6 items of 72 bytes
NTP_MODE7 = bytes.fromhex("d700032a00060048") + bytes(6 * 72)
#: mode 7 refused: response, error 4, no items
NTP_MODE7_ERROR = bytes.fromhex("9700032a40000000")
#: a BMC offering IPMI 2.0, auth types none/MD2/MD5/password, non-null user names only
IPMI_LOCKED = bytes.fromhex("0600ff0700000000000000000010811c6320003800019704030000000009")
#: the same BMC with anonymous login and null user names enabled
IPMI_ANONYMOUS = bytes.fromhex("0600ff0700000000000000000010811c632000380001970303000000000a")
#: Get Channel Authentication Capabilities refused with completion code 0xC1
IPMI_REFUSED = bytes.fromhex("0600ff0700000000000000000008811c63200038c1e7")
SSDP_REPLY = (
    b"HTTP/1.1 200 OK\r\n"
    b"CACHE-CONTROL: max-age=100\r\n"
    b"EXT:\r\n"
    b"LOCATION: http://10.5.0.9:80/description.xml\r\n"
    b"SERVER: Linux/3.14.0 UPnP/1.0 IpBridge/1.26.0\r\n"
    b"ST: upnp:rootdevice\r\n"
    b"USN: uuid:2f402f80-da50-11e1-9b23-001788255acc::upnp:rootdevice\r\n"
    b"\r\n"
)
#: GetResponse, request id 0x1a2b3c4d, sysDescr spread over two lines as IOS reports it
SNMP_SYSDESCR = bytes.fromhex(
    "305502010104067075626c6963a24802041a2b3c4d020100020100303a303806082b06010201010100042c4369"
    "73636f20494f5320536f6674776172652c2043323936300d0a56657273696f6e2031352e302832295345"
)
#: GetResponse, request id 0x1a2b3c4d, noSuchObject for sysDescr.0
SNMP_NO_SUCH = bytes.fromhex(
    "302902010104067075626c6963a21c02041a2b3c4d020100020100300e300c06082b060102010101008000"
)
SNMP_REQUEST_ID = 0x1A2B3C4D


@pytest.fixture(autouse=True)
def _no_socket_without_a_stand_in(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _no_socket(_factory: object, *, remote: object) -> object:
        raise AssertionError(f"the test opened a UDP socket (remote={remote}) without a stand-in")

    monkeypatch.setattr(udp_checks, "_open_datagram", _no_socket)


# --- a fake network ---------------------------------------------------------------------------

Answer = Callable[[bytes], "list[bytes] | BaseException"]


@dataclass
class _Wire:
    """How each address and port answers, and what the code under test opened and sent."""

    answers: dict[tuple[str, int], Answer] = field(default_factory=dict)
    #: answer from this port instead of the one asked (a UPnP stack replying from its own socket)
    reply_port: int | None = None
    #: answer from this address instead of the one asked (anybody else on the segment)
    reply_ip: str | None = None
    opened: list[tuple[str, int] | None] = field(default_factory=list)
    sent: list[tuple[tuple[str, int], bytes]] = field(default_factory=list)


class _FakeTransport:
    def __init__(
        self, wire: _Wire, protocol: udp_checks._Collector, remote: tuple[str, int] | None
    ) -> None:
        self._wire = wire
        self._protocol = protocol
        self._remote = remote

    def sendto(self, data: bytes, addr: tuple[str, int] | None = None) -> None:
        dest = addr or self._remote
        assert dest is not None
        self._wire.sent.append((dest, data))
        answer = self._wire.answers.get(dest)
        if answer is None:
            return
        outcome = answer(data)
        loop = asyncio.get_running_loop()
        if isinstance(outcome, BaseException):
            loop.call_soon(self._protocol.error_received, outcome)
            return
        source = (self._wire.reply_ip or dest[0], self._wire.reply_port or dest[1])
        if self._remote is not None and source != self._remote:
            return  # a connected socket never hears another source, as the kernel arranges
        for reply in outcome:
            loop.call_soon(self._protocol.datagram_received, reply, source)

    def close(self) -> None:
        return None


def _install(monkeypatch: pytest.MonkeyPatch, wire: _Wire) -> _Wire:
    async def _open(
        factory: Callable[[], udp_checks._Collector], *, remote: tuple[str, int] | None
    ) -> _FakeTransport:
        wire.opened.append(remote)
        protocol = factory()
        return _FakeTransport(wire, protocol, remote)

    monkeypatch.setattr(udp_checks, "_open_datagram", _open)
    return wire


def _replies(*replies: bytes) -> Answer:
    return lambda _request: list(replies)


# --- the packets --------------------------------------------------------------------------------


def test_the_ntp_control_request_is_a_readvar_for_the_system_variables() -> None:
    # LI 0, version 2, mode 6; opcode 2; the sequence given; association, offset and count zero
    assert build_ntp_readvar(0x1234) == bytes.fromhex("160212340000000000000000")


def test_the_ntp_private_request_is_the_standard_monlist_query_with_sequence_zero() -> None:
    # mode 7 version 2, implementation 3 (XNTPD), request 42 (MON_GETLIST_1); ntpd refuses a
    # private request whose sequence is not zero, so it has no id to randomise
    assert NTP_MONLIST_REQUEST == bytes.fromhex("1700032a00000000")


def test_the_ipmi_request_is_the_standard_session_less_capabilities_probe() -> None:
    assert build_ipmi_auth_caps(0) == bytes.fromhex(
        "0600ff07" "00" "00000000" "00000000" "09" "2018c8" "810038" "8e04" "b5"
    )


def test_the_ipmi_request_never_opens_a_session_or_names_a_user() -> None:
    for _ in range(64):
        packet = build_ipmi_auth_caps()
        message = packet[14:]
        assert len(packet) == 23  # no room for a user name; RAKP messages are far longer
        assert packet[4:13] == bytes(9)  # auth type none, session sequence and id zero
        assert packet[13] == len(message) == 9
        assert message[5] == 0x38  # Get Channel Authentication Capabilities, nothing else
        assert sum(message[:3]) & 0xFF == 0 and sum(message[3:]) & 0xFF == 0


def test_the_ssdp_request_is_a_unicast_search_with_no_user_agent() -> None:
    lines = build_ssdp_msearch("10.5.0.9").decode("ascii").split("\r\n")

    assert lines[0] == "M-SEARCH * HTTP/1.1"
    assert "HOST: 10.5.0.9:1900" in lines  # the host itself, never 239.255.255.250
    assert {'MAN: "ssdp:discover"', "MX: 1", "ST: ssdp:all"} <= set(lines)
    assert not any(line.lower().startswith("user-agent") for line in lines)
    assert lines[-2:] == ["", ""]


def test_the_ssdp_request_will_not_write_anything_but_an_address_into_its_host_header() -> None:
    with pytest.raises(ValueError):
        build_ssdp_msearch("10.5.0.9:1900\r\nUSER-AGENT: x")


def test_the_snmp_request_is_a_v2c_get_of_sysdescr_with_community_public() -> None:
    assert build_snmp_get_sysdescr(SNMP_REQUEST_ID) == bytes.fromhex(
        "302902010104067075626c6963a01c02041a2b3c4d020100020100300e300c06082b060102010101000500"
    )


@pytest.mark.parametrize(
    ("request_id", "encoded"),
    [(1, "020101"), (0x7F, "02017f"), (0x80, "02020080"), (0x7FFFFFFF, "02047fffffff")],
)
def test_the_snmp_request_id_always_encodes_as_a_positive_integer(
    request_id: int, encoded: str
) -> None:
    assert bytes.fromhex(encoded) in build_snmp_get_sysdescr(request_id)


def test_no_request_carries_a_fixed_transaction_id() -> None:
    ntp = {build_ntp_readvar()[2:4] for _ in range(32)}
    ipmi = {build_ipmi_auth_caps()[18] for _ in range(32)}
    snmp = {build_snmp_get_sysdescr()[13:] for _ in range(32)}

    assert len(ntp) > 1 and len(ipmi) > 1 and len(snmp) > 1


def test_no_request_carries_a_product_string() -> None:
    builders: list[Callable[[], bytes]] = [
        build_ntp_readvar,
        lambda: NTP_MONLIST_REQUEST,
        build_ipmi_auth_caps,
        lambda: build_ssdp_msearch("10.5.0.9"),
        build_snmp_get_sysdescr,
    ]
    for build in builders:
        for _ in range(32):
            packet = build().lower()
            for word in (b"ares", b"assail", b"charlemagne", b"sidewinder", b"hellfire"):
                assert word not in packet
            assert b"user-agent" not in packet


# --- how replies read ---------------------------------------------------------------------------


def test_ntp_answering_both_modes_names_both_with_the_daemons_version_and_system() -> None:
    detail = describe_ntp([NTP_MODE6, NTP_MODE7])

    assert detail.startswith("mode 6 READVAR answered (version=ntpd 4.2.8p15@1.3728-o")
    assert "system=Linux/5.15.0-91-generic" in detail
    assert detail.endswith("; mode 7 MON_GETLIST returned 6 entries")


def test_ntp_with_monlist_off_says_which_mode_answered() -> None:
    assert describe_ntp([NTP_MODE7_ERROR]) == "mode 7 MON_GETLIST refused (error 4)"
    assert "mode 7" not in describe_ntp([NTP_MODE6])


def test_a_reply_that_is_not_the_protocol_asked_is_still_an_open_port() -> None:
    result = settle(UdpService.NTP, Exchange(replies=(b"hello",)), describe_ntp)

    assert result.state is UdpState.OPEN
    assert result.detail == "answered, but not with an NTP mode 6 or mode 7 reply"


def test_a_locked_down_bmc_reads_as_ipmi_2_with_no_anonymous_login() -> None:
    assert describe_ipmi([IPMI_LOCKED]) == (
        "IPMI 2.0 supported; anonymous login disabled; null user names disabled; "
        "auth types none, MD2, MD5, password"
    )


def test_a_bmc_that_takes_anyone_says_so() -> None:
    detail = describe_ipmi([IPMI_ANONYMOUS])

    assert "anonymous login enabled" in detail and "null user names enabled" in detail


def test_an_ipmi_refusal_and_a_bad_checksum_read_differently() -> None:
    assert describe_ipmi([IPMI_REFUSED]) == "IPMI answered with completion code 0xc1"
    corrupt = IPMI_LOCKED[:-1] + bytes([IPMI_LOCKED[-1] ^ 0xFF])
    assert describe_ipmi([corrupt]) == "answered, but not with an IPMI reply"


def test_ssdp_reports_the_server_header_and_nothing_else() -> None:
    assert describe_ssdp([SSDP_REPLY]) == "Linux/3.14.0 UPnP/1.0 IpBridge/1.26.0"
    assert describe_ssdp([SSDP_REPLY.replace(b"SERVER:", b"Server:")]) == (
        "Linux/3.14.0 UPnP/1.0 IpBridge/1.26.0"
    )
    assert describe_ssdp([b"HTTP/1.1 200 OK\r\nST: ssdp:all\r\n\r\n"]) is None
    assert describe_ssdp([b"\x00\x01"]) == "answered, but not with an HTTP response"


def test_snmp_reports_sysdescr_on_one_line() -> None:
    result = settle(
        UdpService.SNMP,
        Exchange(replies=(SNMP_SYSDESCR,)),
        lambda replies: describe_snmp(replies, request_id=SNMP_REQUEST_ID),
    )

    assert result == UdpCheckResult(
        port=161,
        service=UdpService.SNMP,
        state=UdpState.OPEN,
        detail="Cisco IOS Software, C2960 Version 15.0(2)SE",
    )


def test_snmp_tells_a_missing_value_and_a_stray_reply_apart() -> None:
    assert describe_snmp([SNMP_NO_SUCH], request_id=SNMP_REQUEST_ID) == (
        "SNMP answered, but has no sysDescr.0"
    )
    assert describe_snmp([SNMP_SYSDESCR], request_id=7) == "answered, but not to this request"


@pytest.mark.parametrize(
    ("service", "reply"),
    [
        (UdpService.NTP, NTP_MODE6),
        (UdpService.NTP, NTP_MODE7),
        (UdpService.IPMI, IPMI_LOCKED),
        (UdpService.SSDP, SSDP_REPLY),
        (UdpService.SNMP, SNMP_SYSDESCR),
    ],
)
def test_every_truncation_of_a_reply_still_reads_as_an_answer(
    service: UdpService, reply: bytes
) -> None:
    describe: dict[UdpService, Callable[[list[bytes]], str | None]] = {
        UdpService.NTP: describe_ntp,
        UdpService.IPMI: describe_ipmi,
        UdpService.SSDP: describe_ssdp,
        UdpService.SNMP: lambda replies: describe_snmp(replies, request_id=SNMP_REQUEST_ID),
    }
    for cut in range(1, len(reply)):
        result = settle(service, Exchange(replies=(reply[:cut],)), describe[service])
        assert result.state is UdpState.OPEN


def test_a_detail_is_bounded_and_free_of_control_characters() -> None:
    assert clean_detail("a\x00b\x1b[31mc\u200bd\r\ne") == "a b [31mc d e"
    assert len(clean_detail("x" * 1_000) or "") == MAX_DETAIL
    assert clean_detail("\x00\x01") is None
    assert clean_detail(None) is None


# --- one exchange on the (fake) wire ------------------------------------------------------------


async def test_an_ntp_server_answering_both_modes_is_open_and_both_requests_went_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wire = _install(monkeypatch, _Wire(answers={("10.5.0.4", 123): _replies(NTP_MODE6, NTP_MODE7)}))
    loop = asyncio.get_running_loop()
    started = loop.time()

    result = await run_check("10.5.0.4", UdpService.NTP, intrusive=False, timeout=5.0)

    assert result.state is UdpState.OPEN and result.port == 123
    assert "mode 6" in (result.detail or "") and "mode 7" in (result.detail or "")
    assert wire.opened == [("10.5.0.4", 123)]  # a connected socket, so an ICMP refusal is heard
    assert [packet[0] & 0x07 for _, packet in wire.sent] == [6, 7]
    assert loop.time() - started < 1.0  # both modes answered: no waiting out the timeout


async def test_an_icmp_port_unreachable_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(
        monkeypatch,
        _Wire(answers={("10.5.0.4", 623): lambda _r: ConnectionRefusedError(errno.ECONNREFUSED)}),
    )

    result = await run_check("10.5.0.4", UdpService.IPMI, intrusive=False, timeout=1.0)

    assert result == UdpCheckResult(port=623, service=UdpService.IPMI, state=UdpState.CLOSED)


async def test_silence_is_no_response(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(monkeypatch, _Wire())

    result = await run_check("10.5.0.4", UdpService.SNMP, intrusive=True, timeout=0.05)

    assert result == UdpCheckResult(port=161, service=UdpService.SNMP, state=UdpState.NO_RESPONSE)


async def test_any_other_socket_error_is_no_response_with_the_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unreachable = OSError(errno.EHOSTUNREACH, "No route to host")
    _install(monkeypatch, _Wire(answers={("10.5.0.4", 123): lambda _r: unreachable}))

    result = await run_check("10.5.0.4", UdpService.NTP, intrusive=False, timeout=1.0)

    assert result.state is UdpState.NO_RESPONSE
    assert "No route to host" in (result.detail or "")


async def test_ssdp_hears_a_reply_from_another_port_of_the_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wire = _install(
        monkeypatch,
        _Wire(answers={("10.5.0.9", 1900): _replies(SSDP_REPLY)}, reply_port=49_152),
    )

    result = await run_check("10.5.0.9", UdpService.SSDP, intrusive=False, timeout=1.0)

    assert result.state is UdpState.OPEN
    assert result.detail == "Linux/3.14.0 UPnP/1.0 IpBridge/1.26.0"
    assert wire.opened == [None]  # unconnected, so it hears any port of the host
    assert [dest for dest, _ in wire.sent] == [("10.5.0.9", 1900)]


async def test_ssdp_ignores_a_reply_from_any_other_host(monkeypatch: pytest.MonkeyPatch) -> None:
    _install(
        monkeypatch,
        _Wire(answers={("10.5.0.9", 1900): _replies(SSDP_REPLY)}, reply_ip="10.5.0.66"),
    )

    result = await run_check("10.5.0.9", UdpService.SSDP, intrusive=False, timeout=0.05)

    assert result.state is UdpState.NO_RESPONSE


async def test_a_socket_the_agent_cannot_open_is_no_response_with_the_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _cannot(_factory: object, *, remote: object) -> object:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(udp_checks, "_open_datagram", _cannot)

    result = await run_check("10.5.0.255", UdpService.NTP, intrusive=False, timeout=0.5)

    assert result.state is UdpState.NO_RESPONSE
    assert "could not open a socket" in (result.detail or "")


# --- what is never sent -------------------------------------------------------------------------


@pytest.mark.parametrize("service", list(UdpService))
@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",  # loopback
        "169.254.169.254",  # link-local cloud metadata
        "100.100.100.200",  # Alibaba metadata inside CGNAT
        "239.255.255.250",  # the SSDP multicast group
        "224.0.0.1",  # multicast
        "255.255.255.255",  # broadcast
        "0.0.0.0",  # unspecified
        "printer.lab.local",  # a name is never resolved here
        "fd00::5",  # IPv6: the checks are IPv4 only
    ],
)
async def test_an_address_the_agent_never_dials_is_refused_before_any_socket_opens(
    service: UdpService, address: str
) -> None:
    # the autouse fixture fails the test if a socket is opened
    with pytest.raises(CheckRefused):
        await run_check(address, service, intrusive=True, timeout=0.5)


async def test_snmp_is_refused_on_a_run_that_is_not_intrusive() -> None:
    with pytest.raises(CheckRefused, match="intrusive"):
        await run_check("10.5.0.4", UdpService.SNMP, intrusive=False, timeout=0.5)


def test_a_request_names_each_check_once_and_snmp_only_when_intrusive() -> None:
    asked = [UdpService.SSDP, UdpService.NTP, UdpService.SSDP]

    assert requested_checks(asked, intrusive=False) == (UdpService.SSDP, UdpService.NTP)
    assert requested_checks([UdpService.SNMP], intrusive=True) == (UdpService.SNMP,)
    with pytest.raises(ValueError, match="intrusive"):
        requested_checks([UdpService.NTP, UdpService.SNMP], intrusive=False)


# --- the pool -----------------------------------------------------------------------------------


def _result(service: UdpService) -> UdpCheckResult:
    return UdpCheckResult(
        port=udp_checks.PORTS[service], service=service, state=UdpState.NO_RESPONSE
    )


async def test_checks_come_back_in_job_order_and_never_exceed_the_concurrency() -> None:
    in_flight, peak = 0, 0

    async def check(ip: str, service: UdpService, *, intrusive: bool, timeout: float):
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01 if ip.endswith(".1") else 0)
        in_flight -= 1
        return _result(service)

    jobs = [(f"10.5.0.{i}", s) for i in (1, 2, 3) for s in (UdpService.NTP, UdpService.SSDP)]

    results, complete = await run_checks(
        jobs, intrusive=False, deadline=1e9, concurrency=2, check=check
    )

    assert complete
    assert peak == 2
    assert [r.service if r else None for r in results] == [s for _, s in jobs]


async def test_a_check_starts_only_while_its_whole_timeout_fits_before_the_deadline() -> None:
    now = [0.0]

    async def check(ip: str, service: UdpService, *, intrusive: bool, timeout: float):
        now[0] += timeout
        return _result(service)

    jobs = [(f"10.5.0.{i}", UdpService.NTP) for i in range(1, 6)]

    results, complete = await run_checks(
        jobs,
        intrusive=False,
        deadline=5.0,
        timeout=2.0,
        concurrency=1,
        clock=lambda: now[0],
        check=check,
    )

    assert not complete
    assert [r is not None for r in results] == [True, True, False, False, False]


async def test_a_refused_check_is_skipped_and_the_rest_still_run() -> None:
    async def check(ip: str, service: UdpService, *, intrusive: bool, timeout: float):
        if ip == "10.5.0.2":
            raise CheckRefused("never dialled")
        return _result(service)

    jobs = [(f"10.5.0.{i}", UdpService.IPMI) for i in (1, 2, 3)]

    results, complete = await run_checks(jobs, intrusive=False, deadline=1e9, check=check)

    assert complete
    assert [r is not None for r in results] == [True, False, True]


def test_the_wire_form_of_a_result_is_the_contracts() -> None:
    result = UdpCheckResult(port=123, service=UdpService.NTP, state=UdpState.OPEN, detail="x")

    assert result.model_dump(mode="json") == {
        "port": 123,
        "service": "ntp",
        "state": "open",
        "detail": "x",
    }
