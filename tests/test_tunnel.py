"""Data-plane tunnel client: URL derivation, frame codec, destination authorization (IP
literals against the registered networks, hostnames resolved here and checked either way),
and OPEN-frame resilience (a bad or out-of-scope target is refused, never a crash)."""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import json
import socket
import ssl
import types

import pytest
from websockets.exceptions import InvalidStatus

from agent import tunnel
from agent.hostpins import HostPins
from agent.tunnel import (
    _ARES_OPEN_TIMEOUT_S,
    _CLOSE,
    _DATA,
    _DIAL_BUDGET,
    _HOSTS_REPORTED_MAX,
    _OPEN,
    _OPEN_ERR,
    _OPEN_OK,
    _PROBE_TIMEOUT,
    _RESOLVE_TIMEOUT,
    HostApproval,
    RefusalLog,
    Refused,
    globally_routable,
    host_approval,
    TunnelClient,
    TunnelManager,
    _decode,
    _encode,
    explain_probe_failure,
    normalize_host,
    probe,
    summarize_addresses,
    tunnel_url,
)


class _FakeReader:
    """A stream reader that never produces data, so a relayed stream just idles in the test."""

    async def read(self, _n: int) -> bytes:
        await asyncio.sleep(3600)
        return b""


class _FakeWriter:
    """A stream writer stub for an opened dial; nothing in these tests writes to the target."""

    def write(self, _data: bytes) -> None:
        return None

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None


class _RecordingWS:
    """Stands in for a live WebSocket, capturing the frames the client sends."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    async def send(self, frame: bytes) -> None:
        self.sent.append(frame)


def _client(
    networks: list[str] | None = None,
    allowed_hosts: set[str] | None = None,
    scoped_hosts: set[str] | None = None,
    ceiling: bool = False,
) -> TunnelClient:
    return TunnelClient(
        "ws://x/api/v1/agent/tunnel",
        "tok",
        networks if networks is not None else ["10.0.0.0/24", "192.168.1.0/24"],
        allowed_hosts if allowed_hosts is not None else set(),
        scoped_hosts=scoped_hosts if scoped_hosts is not None else set(),
        ssl_context=None,
        networks_are_ceiling=ceiling,
    )


def _stub_resolver(client: TunnelClient, mapping: dict[str, list[str]]) -> None:
    """Resolve names from ``mapping`` instead of touching real DNS; unknown names fail."""

    async def resolve(host: str, port: int) -> list[str]:
        if host not in mapping:
            raise Refused(f"{host} did not resolve on this agent")
        return mapping[host]

    client._resolve = resolve  # type: ignore[method-assign]


def test_tunnel_url_maps_scheme_and_path() -> None:
    assert tunnel_url("https://ares.assailai.com") == "wss://ares.assailai.com/api/v1/agent/tunnel"
    assert (
        tunnel_url("http://host.docker.internal:8000/")
        == "ws://host.docker.internal:8000/api/v1/agent/tunnel"
    )


def test_frame_round_trips() -> None:
    assert _decode(_encode(_DATA, 7, b"hello")) == (_DATA, 7, b"hello")


def test_open_budget_stays_under_ares_timeout() -> None:
    # our worst case for one OPEN must land before ares gives up waiting, or a slow-but-answered
    # dial reads as ares' timeout instead of our reason. Pins the cross-repo invariant so raising
    # our budget past ares' wait fails loudly (ARES-1991).
    assert _RESOLVE_TIMEOUT + _DIAL_BUDGET < _ARES_OPEN_TIMEOUT_S


def test_normalize_host_is_case_and_root_dot_insensitive() -> None:
    assert normalize_host("Bank.Internal.") == "bank.internal"
    assert normalize_host("  bank.internal ") == "bank.internal"


# ── IP literals: unchanged behaviour ──────────────────────────────────────────
def test_ip_inside_registered_networks_is_dialed_as_is() -> None:
    client = _client()
    assert asyncio.run(client._approved_addresses("10.0.0.5", 80)) == ["10.0.0.5"]
    assert asyncio.run(client._approved_addresses("192.168.1.200", 443)) == ["192.168.1.200"]


def test_ip_outside_registered_networks_is_refused() -> None:
    client = _client()
    with pytest.raises(Refused):
        asyncio.run(client._approved_addresses("8.8.8.8", 53))


# ── hostnames: resolved here, then authorized ─────────────────────────────────
def test_name_resolving_into_registered_networks_is_allowed() -> None:
    client = _client()
    _stub_resolver(client, {"bank.internal": ["10.0.0.7"]})
    assert asyncio.run(client._approved_addresses("bank.internal", 8000)) == ["10.0.0.7"]


def test_name_resolving_outside_networks_is_refused_without_a_pushed_host() -> None:
    client = _client()
    _stub_resolver(client, {"staging.acme.com": ["203.0.113.10"]})
    with pytest.raises(Refused, match="not an approved target"):
        asyncio.run(client._approved_addresses("staging.acme.com", 443))


def test_pushed_host_allows_a_name_outside_the_networks() -> None:
    client = _client(allowed_hosts={"staging.acme.com"})
    _stub_resolver(client, {"staging.acme.com": ["203.0.113.10"]})
    assert asyncio.run(client._approved_addresses("staging.acme.com", 443)) == ["203.0.113.10"]


def test_pushed_host_match_ignores_case_and_root_dot() -> None:
    client = _client(allowed_hosts={"staging.acme.com"})
    _stub_resolver(client, {"Staging.Acme.com.": ["203.0.113.10"]})
    assert asyncio.run(client._approved_addresses("Staging.Acme.com.", 443)) == ["203.0.113.10"]


def test_a_name_is_refused_once_its_host_leaves_the_pushed_set() -> None:
    # the set is shared with the manager and mutated in place, so a hunt ending closes the door
    # on the live connection without a reconnect.
    hosts = {"staging.acme.com"}
    client = _client(allowed_hosts=hosts)
    _stub_resolver(client, {"staging.acme.com": ["203.0.113.10"]})
    assert asyncio.run(client._approved_addresses("staging.acme.com", 443)) == ["203.0.113.10"]
    hosts.clear()
    with pytest.raises(Refused):
        asyncio.run(client._approved_addresses("staging.acme.com", 443))


def test_a_name_with_any_address_outside_the_networks_needs_the_pushed_set() -> None:
    # a split answer must not sneak past on the strength of one in-network address.
    client = _client()
    _stub_resolver(client, {"mixed.internal": ["10.0.0.7", "8.8.8.8"]})
    with pytest.raises(Refused):
        asyncio.run(client._approved_addresses("mixed.internal", 80))


def test_unresolvable_name_is_refused() -> None:
    client = _client()
    _stub_resolver(client, {})
    with pytest.raises(Refused, match="did not resolve"):
        asyncio.run(client._approved_addresses("nowhere.internal", 80))


def test_resolve_deduplicates_and_preserves_order() -> None:
    client = _client()

    async def fake_getaddrinfo(host: str, port: int, **kwargs: object) -> list[tuple]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", port)),
        ]

    async def run() -> list[str]:
        asyncio.get_running_loop().getaddrinfo = fake_getaddrinfo  # type: ignore[method-assign]
        return await client._resolve("bank.internal", 8000)

    assert asyncio.run(run()) == ["10.0.0.7", "10.0.0.8"]


def test_unparseable_address_is_never_treated_as_inside_the_networks() -> None:
    client = _client(networks=["10.0.0.0/8", "fe80::/10"])
    assert client._in_allowed_networks("not-an-address") is False
    # a scope id is legal and still compared on the address itself.
    assert client._in_allowed_networks("fe80::1%eth0") is True


# ── OPEN-frame handling ───────────────────────────────────────────────────────
def _client_with_ws(allowed_hosts: set[str] | None = None) -> tuple[TunnelClient, _RecordingWS]:
    client = _client(["10.0.0.0/24"], allowed_hosts)
    ws = _RecordingWS()
    client._ws = ws
    return client, ws


def test_malformed_open_frame_is_refused_not_fatal() -> None:
    # a garbled OPEN payload answers OPEN_ERR (so ares fails that stream fast) and never raises.
    client, ws = _client_with_ws()
    asyncio.run(client._open(5, b"not json at all"))
    assert _decode(ws.sent[0])[:2] == (_OPEN_ERR, 5)


def test_open_outside_allowlist_is_refused() -> None:
    # a target the agent was never registered for is refused at OPEN.
    client, ws = _client_with_ws()
    asyncio.run(client._open(9, json.dumps({"host": "8.8.8.8", "port": 53}).encode()))
    assert _decode(ws.sent[0])[:2] == (_OPEN_ERR, 9)


def test_open_with_an_unauthorized_name_is_refused() -> None:
    client, ws = _client_with_ws()
    _stub_resolver(client, {"evil.example.com": ["203.0.113.10"]})
    asyncio.run(client._open(11, json.dumps({"host": "evil.example.com", "port": 80}).encode()))
    assert _decode(ws.sent[0])[:2] == (_OPEN_ERR, 11)


def test_open_dials_the_resolved_address_not_the_name(monkeypatch: pytest.MonkeyPatch) -> None:
    # the check and the connect must land on the same destination, so the dial uses the address
    # we authorized rather than going back through the resolver.
    client, ws = _client_with_ws({"bank.internal"})
    _stub_resolver(client, {"bank.internal": ["203.0.113.10"]})
    dialed: list[tuple[str, int]] = []

    async def fake_open_connection(host: str, port: int):
        dialed.append((host, port))
        raise OSError("no listener in the test")

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    asyncio.run(client._open(13, json.dumps({"host": "bank.internal", "port": 8000}).encode()))
    assert dialed == [("203.0.113.10", 8000)]
    assert _decode(ws.sent[0])[:2] == (_OPEN_ERR, 13)  # the dial failed, so the stream fails


def test_open_err_carries_the_refusal_reason() -> None:
    """The reason rides the OPEN_ERR payload so ares can log WHY, not a bare 'timed out'."""
    client, ws = _client_with_ws()
    asyncio.run(client._open(9, json.dumps({"host": "8.8.8.8", "port": 53}).encode()))
    opcode, stream_id, payload = _decode(ws.sent[0])
    assert (opcode, stream_id) == (_OPEN_ERR, 9)
    assert "registered networks" in payload.decode("utf-8")


def test_open_falls_back_to_the_second_address(monkeypatch: pytest.MonkeyPatch) -> None:
    """A dead first record must not sink the name: the next resolved address is tried, and the
    stream opens on it."""
    client, ws = _client_with_ws({"bank.internal"})
    _stub_resolver(client, {"bank.internal": ["203.0.113.10", "203.0.113.11"]})
    dialed: list[str] = []

    async def fake_open_connection(host: str, port: int):
        dialed.append(host)
        if host == "203.0.113.10":
            raise OSError("connection refused")
        return _FakeReader(), _FakeWriter()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    asyncio.run(client._open(21, json.dumps({"host": "bank.internal", "port": 8000}).encode()))
    assert dialed == ["203.0.113.10", "203.0.113.11"]  # tried both, in order
    assert _decode(ws.sent[0])[:2] == (_OPEN_OK, 21)  # opened on the one that answered


def test_open_err_names_every_address_it_tried(monkeypatch: pytest.MonkeyPatch) -> None:
    """When all addresses fail, the reason names each one so an operator can see what was tried."""
    client, ws = _client_with_ws({"bank.internal"})
    _stub_resolver(client, {"bank.internal": ["203.0.113.10", "203.0.113.11"]})

    async def fake_open_connection(host: str, port: int):
        raise OSError("connection refused")

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    asyncio.run(client._open(22, json.dumps({"host": "bank.internal", "port": 8000}).encode()))
    opcode, stream_id, payload = _decode(ws.sent[0])
    reason = payload.decode("utf-8")
    assert (opcode, stream_id) == (_OPEN_ERR, 22)
    assert "203.0.113.10" in reason and "203.0.113.11" in reason


def test_a_close_cancels_a_still_opening_stream() -> None:
    """A CLOSE for a stream whose dial is still in flight cancels it, so no late OPEN_OK/ERR is
    sent for a stream ares has abandoned."""
    client, ws = _client_with_ws({"bank.internal"})
    _stub_resolver(client, {"bank.internal": ["203.0.113.10"]})

    async def go() -> None:
        async def hang(host: str, port: int):
            await asyncio.sleep(3600)

        import agent.tunnel as tunnel_mod

        tunnel_mod.asyncio.open_connection = hang  # type: ignore[assignment]
        await client._handle(_encode(_OPEN, 30, json.dumps({"host": "bank.internal", "port": 8000}).encode()))
        assert 30 in client._opening
        await client._handle(_encode(_CLOSE, 30))
        await asyncio.sleep(0)  # let the cancellation settle
        assert 30 not in client._opening
        assert ws.sent == []  # nothing was ever sent for the abandoned stream

    asyncio.run(go())


def test_concurrent_opens_do_not_block_each_other(monkeypatch: pytest.MonkeyPatch) -> None:
    """One slow dial must not hold up a second OPEN behind it: the fast one answers first."""
    client, ws = _client_with_ws({"slow.internal", "fast.internal"})
    _stub_resolver(
        client, {"slow.internal": ["203.0.113.10"], "fast.internal": ["203.0.113.11"]}
    )

    async def fake_open_connection(host: str, port: int):
        if host == "203.0.113.10":
            await asyncio.sleep(3600)  # the slow one never answers in the test
        return _FakeReader(), _FakeWriter()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    async def go() -> None:
        await client._handle(
            _encode(_OPEN, 40, json.dumps({"host": "slow.internal", "port": 443}).encode())
        )
        await client._handle(
            _encode(_OPEN, 41, json.dumps({"host": "fast.internal", "port": 443}).encode())
        )
        await asyncio.sleep(0.05)  # the fast dial completes while the slow one is still parked
        opened = [_decode(f)[1] for f in ws.sent if _decode(f)[0] == _OPEN_OK]
        assert opened == [41]  # the fast stream opened; the slow one is still in flight
        assert 40 in client._opening

    asyncio.run(go())


# ── manager: the pushed set ───────────────────────────────────────────────────
def test_manager_sync_replaces_the_pushed_host_set_in_place() -> None:
    manager = TunnelManager("ws://x", "tok", ["10.0.0.0/24"], ssl_context=None)
    shared = manager._allowed_hosts
    manager.sync(False, allowed_hosts=["Bank.Internal.", "  ", "staging.acme.com"])
    assert shared == {"bank.internal", "staging.acme.com"}
    manager.sync(False, allowed_hosts=[])
    assert shared == set()
    assert shared is manager._allowed_hosts  # the live client holds this same object


# ── refusal logging: readable at hundreds-per-run volumes ─────────────────────
def test_summarize_addresses_names_a_few_then_counts_the_rest() -> None:
    assert summarize_addresses(["1.1.1.1", "2.2.2.2"]) == "1.1.1.1, 2.2.2.2"
    many = [f"10.0.0.{n}" for n in range(1, 9)]
    assert summarize_addresses(many) == "10.0.0.1, 10.0.0.2, 10.0.0.3, +5 more"


def test_a_refused_host_is_explained_once_then_only_counted(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """One assessment refuses the same telemetry host hundreds of times; a per-dial WARNING would
    bury the refusal an operator actually needs to see."""
    log = RefusalLog()
    with caplog.at_level("INFO", logger="ares.agent.tunnel"):
        for _ in range(50):
            log.record("autofill.example.com", "autofill.example.com resolves outside ...")
        log.record("other.example.com", "other.example.com resolves outside ...")

        warnings = [r for r in caplog.records if r.levelname == "WARNING"]
        assert len(warnings) == 2  # one per host, not one per dial
        assert not [r for r in caplog.records if r.levelname == "INFO"]  # rollup not due yet

        caplog.clear()
        log.flush()
        rollup = [r.getMessage() for r in caplog.records if r.levelname == "INFO"]

    assert len(rollup) == 1
    assert "49 further tunnel dial(s) to 1 host(s)" in rollup[0]
    assert "autofill.example.com x49" in rollup[0]


def test_flush_is_quiet_when_nothing_was_suppressed(caplog: pytest.LogCaptureFixture) -> None:
    log = RefusalLog()
    with caplog.at_level("INFO", logger="ares.agent.tunnel"):
        log.record("one.example.com", "one.example.com resolves outside ...")
        caplog.clear()
        log.flush()
        log.flush()
    assert caplog.records == []  # no empty rollups, and no re-explaining a reported host


def test_open_records_the_refusal_once_per_host(caplog: pytest.LogCaptureFixture) -> None:
    """The OPEN path must route refusals through the collapsing log, not straight to a WARNING."""
    client = _client()
    client._ws = _RecordingWS()  # type: ignore[assignment]
    _stub_resolver(client, {"evil.example.com": ["8.8.8.8"]})
    frame = json.dumps({"host": "evil.example.com", "port": 80}).encode()
    with caplog.at_level("INFO", logger="ares.agent.tunnel"):
        for stream_id in range(5):
            asyncio.run(client._open(stream_id, frame))

    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1
    assert "not an approved target" in warnings[0].getMessage()


def test_full_refusal_lines_are_capped_across_distinct_hosts(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The page under test decides what the browser dials, so distinct refused hosts are not ours to
    bound: one referencing a thousand third parties must not produce a thousand WARNING lines."""
    log = RefusalLog()
    with caplog.at_level("INFO", logger="ares.agent.tunnel"):
        for n in range(_HOSTS_REPORTED_MAX * 2):
            log.record(f"host{n}.example.com", f"host{n}.example.com resolves outside ...")

    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == _HOSTS_REPORTED_MAX  # the rest are counted, not printed

    caplog.clear()
    with caplog.at_level("INFO", logger="ares.agent.tunnel"):
        log.flush()
    rollup = [r.getMessage() for r in caplog.records if r.levelname == "INFO"]
    assert len(rollup) == 1
    assert f"to {_HOSTS_REPORTED_MAX} host(s)" in rollup[0]  # the ones over budget still accounted


# --- startup preflight: rehearse the data plane before a hunt depends on it -------------------


def _http_response(status: int):
    """A websockets HTTP response object, as InvalidStatus carries when an upgrade is refused."""
    return types.SimpleNamespace(status_code=status)


def test_a_refused_upgrade_is_named_as_a_refusal_not_a_network_block() -> None:
    # An HTTP status where a 101 belongs is the signature that matters: something spoke HTTP back,
    # so we reached a server and it declined. That is a very different fix from "port blocked".
    explanation = explain_probe_failure(InvalidStatus(_http_response(502)))

    assert "HTTP 502" in explanation
    assert "101" in explanation
    assert "WebSocket upgrades allowed" in explanation


def test_a_rejected_upgrade_points_at_a_stripped_header_when_the_control_plane_works() -> None:
    # 401 on the upgrade while HTTPS succeeds is much more often a proxy dropping the
    # Authorization header than a genuinely bad token, and those have opposite fixes.
    explanation = explain_probe_failure(InvalidStatus(_http_response(401)))

    assert "Authorization" in explanation


def test_a_timed_out_upgrade_is_named_as_a_silent_drop() -> None:
    assert "silently dropping" in explain_probe_failure(TimeoutError())


def test_an_unremarkable_failure_gets_no_invented_explanation() -> None:
    # The raw error is better than a confident guess, so callers append this unconditionally.
    assert explain_probe_failure(OSError("connection refused")) == ""


async def test_the_probe_opens_and_closes_without_sending_anything(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The upgrade completing is the whole result: a probe that sent frames could be mistaken by
    ares for a live tunnel with a stream on it."""
    opened: dict[str, object] = {}

    class _Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            opened["closed"] = True

        async def send(self, _frame):  # pragma: no cover - must never be called
            raise AssertionError("the probe must not send frames")

    def _connect(url, **kwargs):
        opened.update({"url": url, **kwargs})
        return _Connection()

    monkeypatch.setattr("agent.tunnel.websockets.connect", _connect)
    context = ssl.create_default_context()

    await probe("wss://ares.example.com/api/v1/agent/tunnel", "tok", ssl_context=context)

    assert opened["closed"] is True
    assert opened["ssl"] is context  # the shared trust, so the probe proves the real thing
    assert opened["additional_headers"] == {"Authorization": "Bearer tok"}
    assert opened["open_timeout"] == _PROBE_TIMEOUT  # bounded: a blackhole costs one slow start


async def test_the_probe_sends_no_ssl_context_for_a_plaintext_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, object] = {}

    class _Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

    monkeypatch.setattr(
        "agent.tunnel.websockets.connect",
        lambda url, **kwargs: (seen.update(kwargs), _Connection())[1],
    )

    url = "ws://localhost:8080/api/v1/agent/tunnel"
    await probe(url, "tok", ssl_context=ssl.create_default_context())

    assert seen["ssl"] is None


# --- host approval: wildcard, suffix, exact -------------------------------------------------


@pytest.mark.parametrize(
    ("host", "allowed", "expected"),
    [
        # exact, as before
        ("staging.acme.com", {"staging.acme.com"}, HostApproval.EXACT),
        ("other.acme.com", {"staging.acme.com"}, HostApproval.NONE),
        # suffix forms. This is the hole exact-match left: ares ships okta.com / auth0.com /
        # pingone.com as built-in identity providers, but every real tenant is <name>.okta.com,
        # so none of those entries ever matched anything at all.
        ("acme.okta.com", {".okta.com"}, HostApproval.SUFFIX),
        ("acme.okta.com", {"*.okta.com"}, HostApproval.SUFFIX),
        ("okta.com", {".okta.com"}, HostApproval.SUFFIX),
        ("deep.sub.okta.com", {"*.okta.com"}, HostApproval.SUFFIX),
        # a suffix entry must not match a host that merely ENDS WITH the text
        ("notokta.com", {".okta.com"}, HostApproval.NONE),
        ("okta.com.evil.test", {".okta.com"}, HostApproval.NONE),
        # the wildcard opens any name
        ("anything.at.all.example", {"*"}, HostApproval.WILDCARD),
        ("agtacc.allstate.com", {"*"}, HostApproval.WILDCARD),
        # case and the root dot are irrelevant on both sides
        ("ACME.Okta.Com.", {"*.OKTA.com"}, HostApproval.SUFFIX),
        # empties are never a destination
        ("", {"*"}, HostApproval.NONE),
        ("host.example.com", {"", "   "}, HostApproval.NONE),
        # several entries can match at once, and the narrowest decides, whatever order the set
        # iterates in. ares pushes "*" alongside the run's real target while an interactive login
        # is parked, so this is the common case rather than a corner: grading it as a wildcard
        # match would apply the public-address rule to the hunt's own target and refuse it.
        ("acme.okta.com", {"*", "acme.okta.com"}, HostApproval.EXACT),
        ("acme.okta.com", {"*", ".okta.com"}, HostApproval.SUFFIX),
        ("acme.okta.com", {"*", ".okta.com", "acme.okta.com"}, HostApproval.EXACT),
    ],
)
def test_host_approval_reports_the_narrowest_match(
    host: str, allowed: set[str], expected: HostApproval
) -> None:
    assert host_approval(host, allowed) is expected


def test_wildcard_does_not_widen_ip_literals() -> None:
    """The wildcard opens NAMES, and an IP literal is not one: it stays bounded by the registered
    networks. What a wildcard-approved NAME may resolve to is a separate question, answered by the
    address-class tests below - this one deliberately only covers the literal."""
    client = _client(allowed_hosts={"*"})
    with pytest.raises(Refused, match="outside this agent's registered networks"):
        asyncio.run(client._approved_addresses("203.0.113.10", 443))


def test_wildcard_lets_an_unenumerated_login_host_through() -> None:
    client = _client(allowed_hosts={"*"})
    _stub_resolver(client, {"agtacc.allstate.com": ["167.127.118.229"]})
    assert asyncio.run(client._approved_addresses("agtacc.allstate.com", 443)) == ["167.127.118.229"]


# --- address classes: what a pattern-approved name is allowed to resolve to --------------------
#
# a name approved by "*" or a domain suffix matches hosts nobody enumerated, so the name proves
# nothing about intent and the address has to earn the dial. Without this the agent would relay TCP
# to cloud metadata, to services on loopback, and into private segments it was never registered
# for, on nothing more than an approved login domain.
#
# the suffix half matters at least as much as the wildcard: ares ships okta.com / auth0.com /
# pingone.com as built-in identity-provider suffixes, so a suffix entry is not confined to the
# interactive-login window the wildcard lives in.

_SPECIAL_USE = [
    pytest.param("169.254.169.254", id="cloud-metadata"),
    pytest.param("127.0.0.1", id="loopback"),
    pytest.param("192.168.7.9", id="rfc1918-off-scope"),
    pytest.param("10.9.9.9", id="rfc1918-other-block"),
    pytest.param("100.64.0.1", id="cgnat"),
    pytest.param("0.0.0.0", id="unspecified"),
    # is_global is True for both of these, so is_global on its own would have let them through.
    pytest.param("224.0.0.1", id="multicast"),
    pytest.param("239.255.255.250", id="multicast-scoped"),
    pytest.param("203.0.113.5", id="test-net-3"),
    pytest.param("198.18.0.1", id="benchmarking"),
    pytest.param("::1", id="v6-loopback"),
    pytest.param("fe80::1", id="v6-link-local"),
    pytest.param("fc00::1", id="v6-unique-local"),
    pytest.param("ff02::1", id="v6-multicast"),
    pytest.param("::", id="v6-unspecified"),
    # the same two addresses again, spelled as IPv4-mapped IPv6.
    pytest.param("::ffff:169.254.169.254", id="mapped-metadata"),
    pytest.param("::ffff:127.0.0.1", id="mapped-loopback"),
]

# both ways a name can be approved by pattern rather than by name, which get the same rule.
_PATTERNS = [
    pytest.param({"*"}, "login-resource.example.test", id="wildcard"),
    pytest.param({".okta.com"}, "tenant.okta.com", id="suffix"),
]


@pytest.mark.parametrize(("allowed", "host"), _PATTERNS)
@pytest.mark.parametrize("address", _SPECIAL_USE)
def test_a_pattern_approved_name_cannot_reach_special_use_space(
    address: str, allowed: set[str], host: str
) -> None:
    """Kept as a table because this is a policy about the special-use registries, and those shift
    between Python releases: production runs 3.12 while a dev venv may be newer.

    Three rules refuse these now, and any of them is a pass: the dial guard, which holds for every
    approval and owns loopback, link-local, metadata, unspecified and multicast ("never dials");
    the local-evidence rule, which keeps ULA and CGNAT (where the cloud providers park their IPv6
    metadata endpoints) to destinations this agent has its own evidence for ("no evidence it can
    reach"); and the pattern rule, which keeps a pattern off everything else that is not public
    ("not public address space"). tests/test_dial_guard.py pins which rule owns which address."""
    client = _client(networks=["10.0.0.0/24"], allowed_hosts=allowed)
    _stub_resolver(client, {host: [address]})
    with pytest.raises(
        Refused, match="not public address space|never dials|no evidence it can reach"
    ):
        asyncio.run(client._approved_addresses(host, 443))


def test_a_pattern_named_public_address_is_still_reachable() -> None:
    """The whole reason "*" exists: a federated login bounces through hosts nobody can list. The
    fix must not break that."""
    client = _client(networks=["10.0.0.0/24"], allowed_hosts={"*"})
    _stub_resolver(client, {"cdn.example.test": ["93.184.216.34"]})
    assert asyncio.run(client._approved_addresses("cdn.example.test", 443)) == ["93.184.216.34"]


@pytest.mark.parametrize(
    "answers",
    [
        ["93.184.216.34", "10.9.9.9"],
        ["10.9.9.9", "93.184.216.34"],
    ],
)
def test_one_bad_answer_refuses_the_whole_name(answers: list[str]) -> None:
    """Every answer has to pass, not only the one that would be dialled. Whoever controls the DNS
    reply controls its order, so checking a mixed reply and then taking the first record would be
    the same as not checking - hence both orderings here.

    A private record is the case for this rule. A record the dial guard forbids (metadata, loopback)
    is dropped before the rule runs and never dialled, which tests/test_dial_guard.py covers."""
    client = _client(networks=["10.0.0.0/24"], allowed_hosts={"*"})
    _stub_resolver(client, {"mixed.example.test": answers})
    with pytest.raises(Refused, match="not public address space"):
        asyncio.run(client._approved_addresses("mixed.example.test", 443))


def test_an_exact_runtime_target_may_be_a_private_host() -> None:
    """An exact name is a destination ares was told to assess, and an internal target under
    split-horizon DNS answers with a private address. Grading exact with the patterns would refuse
    the hunt's own target."""
    client = _client(networks=["10.0.0.0/24"], allowed_hosts={"intranet.acme.local"})
    _stub_resolver(client, {"intranet.acme.local": ["10.5.0.7"]})
    assert asyncio.run(client._approved_addresses("intranet.acme.local", 443)) == ["10.5.0.7"]


def test_the_login_wildcard_does_not_downgrade_the_hunts_own_target() -> None:
    """The regression the narrowest-match rule exists for: "*" is pushed alongside the real target
    during an interactive login, and a first-match implementation refuses that target."""
    client = _client(networks=["10.0.0.0/24"], allowed_hosts={"*", "intranet.acme.local"})
    _stub_resolver(client, {"intranet.acme.local": ["10.5.0.7"]})
    assert asyncio.run(client._approved_addresses("intranet.acme.local", 443)) == ["10.5.0.7"]


def test_an_operator_scoped_host_reaches_private_space_outside_the_networks() -> None:
    """A standing decision by a person who typed one exact destination. That is the point of scope:
    an operator can add a host this agent's own detection never reached."""
    client = _client(networks=["10.0.0.0/24"], scoped_hosts={"pinned.example.test"})
    _stub_resolver(client, {"pinned.example.test": ["10.5.0.7"]})
    assert asyncio.run(client._approved_addresses("pinned.example.test", 443)) == ["10.5.0.7"]


def test_an_operator_scoped_host_still_cannot_reach_cloud_metadata() -> None:
    """Scope names a host, not the answer its DNS gives at dial time, so it is no route to the
    agent host's own metadata endpoint (ARES-2308). This used to be allowed."""
    client = _client(networks=["10.0.0.0/24"], scoped_hosts={"pinned.example.test"})
    _stub_resolver(client, {"pinned.example.test": ["169.254.169.254"]})
    with pytest.raises(Refused, match="never dials"):
        asyncio.run(client._approved_addresses("pinned.example.test", 443))


def test_a_name_inside_the_registered_networks_needs_no_approval_at_all() -> None:
    client = _client(networks=["10.0.0.0/24"])
    _stub_resolver(client, {"db.acme.local": ["10.0.0.15"]})
    assert asyncio.run(client._approved_addresses("db.acme.local", 443)) == ["10.0.0.15"]


def test_an_unparseable_answer_is_never_globally_routable() -> None:
    """Fail closed: an address we cannot classify is not one we can vouch for."""
    assert globally_routable("not-an-address") is False
    assert globally_routable("") is False


def test_the_checked_address_is_the_one_dialled() -> None:
    """The existing anti-rebinding property, asserted so the restructure above cannot lose it: the
    concrete address that passed the check is returned, never the name for a second lookup."""
    client = _client(networks=["10.0.0.0/24"], allowed_hosts={"*"})
    _stub_resolver(client, {"many.example.test": ["93.184.216.34", "93.184.216.35"]})
    assert asyncio.run(client._approved_addresses("many.example.test", 443)) == ["93.184.216.34", "93.184.216.35"]


# --- static pins ----------------------------------------------------------------------------


def test_a_pin_short_circuits_dns_entirely(tmp_path) -> None:
    """The point of a pin: a name the resolver will not answer still reaches its destination."""
    path = tmp_path / "hosts"
    path.write_text("167.127.118.229 agtacc.allstate.com\n")
    client = TunnelClient(
        "ws://x/api/v1/agent/tunnel",
        "tok",
        ["10.0.0.0/24"],
        {"agtacc.allstate.com"},
        ssl_context=None,
        pins=HostPins(path=path),
    )

    async def go() -> list[str]:
        async def never_answers(*args, **kwargs):  # pragma: no cover - must not be reached
            raise AssertionError("DNS was consulted despite a pin")

        asyncio.get_running_loop().getaddrinfo = never_answers  # type: ignore[method-assign]
        return await client._approved_addresses("agtacc.allstate.com", 443)

    assert asyncio.run(go()) == ["167.127.118.229"]


def test_a_pin_supplies_an_address_never_authorization(tmp_path) -> None:
    """A pinned address still has to pass the ordinary check, so pinning cannot widen the agent."""
    path = tmp_path / "hosts"
    path.write_text("203.0.113.10 rogue.example.com\n")
    client = TunnelClient(
        "ws://x/api/v1/agent/tunnel",
        "tok",
        ["10.0.0.0/24"],
        set(),  # ares approved nothing
        ssl_context=None,
        pins=HostPins(path=path),
    )
    with pytest.raises(Refused, match="not an approved target"):
        asyncio.run(client._approved_addresses("rogue.example.com", 443))


def test_a_resolver_timeout_says_what_happened() -> None:
    """str(TimeoutError()) is empty, so the old message stopped dead at the colon."""
    client = _client()

    async def hang(host, port, **kwargs):
        await asyncio.sleep(3600)

    async def go() -> None:
        loop = asyncio.get_running_loop()
        loop.getaddrinfo = hang  # type: ignore[method-assign]
        with pytest.raises(Refused) as excinfo:
            await client._resolve("slow.example.com", 443)
        message = str(excinfo.value)
        assert message.rstrip().endswith(")"), message
        assert "did not resolve" in message
        assert "the resolver did not answer" in message

    # a real 15s wait would make the suite unusable; shrink the budget for this one assertion.
    import agent.tunnel as tunnel_mod

    original = tunnel_mod._RESOLVE_TIMEOUT
    tunnel_mod._RESOLVE_TIMEOUT = 0.05
    try:
        asyncio.run(go())
    finally:
        tunnel_mod._RESOLVE_TIMEOUT = original


# --- addresses an operator put in the agent's scope by hand -------------------------------------


def test_a_scoped_address_is_dialable_outside_the_registered_networks() -> None:
    """The reason this exists at all.

    The two halves are decided in different places: the agent bounds an IP literal by the networks
    IT detected, while the scope is what ares was told. An operator can legitimately add an address
    the agent's own detection never reached, and without this clause the scan finds that host and
    the tunnel then refuses to dial it, which reads as a machine that exists and cannot be
    assessed.
    """
    client = _client(networks=["10.0.0.0/24"], scoped_hosts={"10.20.1.50"})

    async def go() -> list[str]:
        return await client._approved_addresses("10.20.1.50", 443)

    assert asyncio.run(go()) == ["10.20.1.50"]


def test_a_scoped_address_grants_that_address_and_nothing_beside_it() -> None:
    """Exact match only. The scope is a statement about one machine, so it must never widen into
    the machine's neighbours the way a network entry would."""
    client = _client(networks=["10.0.0.0/24"], scoped_hosts={"10.20.1.50"})

    async def go() -> list[str]:
        return await client._approved_addresses("10.20.1.51", 443)

    with pytest.raises(Refused):
        asyncio.run(go())


def test_a_scoped_name_never_matches_by_suffix() -> None:
    """host_approved beside this one understands wildcards and domain suffixes, because a
    federated login visits hosts nobody can enumerate. A hand-added host is not that, so
    "payroll.corp.local" must not carry "evil.payroll.corp.local" with it."""
    client = _client(networks=["10.0.0.0/24"], scoped_hosts={"payroll.corp.local"})
    _stub_resolver(client, {"evil.payroll.corp.local": ["203.0.113.9"]})

    async def go() -> list[str]:
        return await client._approved_addresses("evil.payroll.corp.local", 443)

    with pytest.raises(Refused):
        asyncio.run(go())


def test_scoped_hosts_reach_a_live_tunnel_without_a_reconnect() -> None:
    """The manager mutates the shared set in place, exactly as it does for the per-hunt allowlist,
    so an address added in the dashboard is dialable on the next beat rather than at the next
    reconnect."""
    manager = TunnelManager(
        "ws://x/api/v1/agent/tunnel", "tok", ["10.0.0.0/24"], ssl_context=None
    )
    shared = manager._scoped_hosts

    manager.sync(False, scoped_hosts=("10.20.1.50",))

    assert shared is manager._scoped_hosts  # same object: a live client sees the update
    assert manager._scoped_hosts == {"10.20.1.50"}


def test_set_networks_widens_what_an_ip_literal_is_bounded_by() -> None:
    """Reachability discovery keeps running after enrollment, so what the agent believes it can
    reach has to be updatable. Reporting a new network to ares without this leaves the scan finding
    hosts the tunnel refuses."""
    manager = TunnelManager(
        "ws://x/api/v1/agent/tunnel", "tok", ["172.23.0.0/16"], ssl_context=None
    )

    manager.set_networks(["172.23.0.0/16", "10.20.0.0/16"])

    assert manager._allowed_networks == ["172.23.0.0/16", "10.20.0.0/16"]


# --- ARES_NETWORKS is a ceiling, and the tunnel is not the way round it -------------------------
#
# An operator who sets ARES_NETWORKS has pinned what this agent may touch. Scan tasks were held to
# it; the tunnel was not, so a scope entry or the exact target of a run reached any address at all
# and the pin was one API call from meaningless.


def _pinned(**kwargs) -> TunnelClient:
    """A client whose networks came from ARES_NETWORKS rather than from its own detection."""
    kwargs.setdefault("networks", ["10.0.0.0/24"])
    return _client(ceiling=True, **kwargs)


def test_an_exactly_approved_name_outside_the_pinned_networks_is_refused() -> None:
    client = _pinned(allowed_hosts={"target.customer.example"})
    _stub_resolver(client, {"target.customer.example": ["203.0.113.9"]})

    with pytest.raises(Refused, match="ceiling"):
        asyncio.run(client._approved_addresses("target.customer.example", 443))


def test_an_operator_scope_entry_outside_the_pinned_networks_is_refused() -> None:
    """The scope list is edited in the dashboard, so it is ares' word and not this box's."""
    client = _pinned(scoped_hosts={"jump.customer.example"})
    _stub_resolver(client, {"jump.customer.example": ["198.51.100.4"]})

    with pytest.raises(Refused, match="ceiling"):
        asyncio.run(client._approved_addresses("jump.customer.example", 443))


def test_a_literal_outside_the_pinned_networks_is_refused_too() -> None:
    """The IP-literal route skips resolution, so it needs the check of its own."""
    client = _pinned(scoped_hosts={"203.0.113.9"})

    with pytest.raises(Refused, match="ceiling"):
        asyncio.run(client._approved_addresses("203.0.113.9", 443))


def test_inside_the_pinned_networks_still_dials() -> None:
    """The ceiling must not cost the agent the job it was pinned to do."""
    client = _pinned(allowed_hosts={"target.customer.example"})
    _stub_resolver(client, {"target.customer.example": ["10.0.0.5"]})

    assert asyncio.run(client._approved_addresses("target.customer.example", 443)) == ["10.0.0.5"]


def test_a_pinned_agent_still_reaches_an_approved_public_host() -> None:
    """ARES_NETWORKS pins which INTERNAL segments the agent may reach; it is not a block on the
    public internet. An approved interactive-login host on a public address (Okta, Entra, a CDN)
    stays reachable through the tunnel even while pinned: that is the ARES-2308 case the exact-name
    rule exists for. The ceiling keeps the agent off OTHER private segments, nothing more."""
    client = _pinned(allowed_hosts={"login.okta.example"})
    _stub_resolver(client, {"login.okta.example": ["93.184.216.34"]})

    assert asyncio.run(client._approved_addresses("login.okta.example", 443)) == ["93.184.216.34"]


def test_without_ares_networks_an_approval_still_widens() -> None:
    """Detected networks are evidence that moves on its own, never a decision, so they do not pin.

    This is the behaviour an agent with no ARES_NETWORKS has always had and still has.
    """
    client = _client(networks=["10.0.0.0/24"], allowed_hosts={"target.customer.example"})
    _stub_resolver(client, {"target.customer.example": ["203.0.113.9"]})

    assert asyncio.run(client._approved_addresses("target.customer.example", 443)) == [
        "203.0.113.9"
    ]


def test_a_pinned_agent_does_not_let_a_later_caller_widen_its_networks() -> None:
    manager = TunnelManager(
        "ws://x/api/v1/agent/tunnel",
        "tok",
        ["10.0.0.0/24"],
        ssl_context=None,
        networks_are_ceiling=True,
    )
    manager.set_networks(["10.0.0.0/24", "203.0.113.0/24"])
    assert manager._allowed_networks == ["10.0.0.0/24"]


def test_an_unpinned_agent_still_follows_its_own_redetection() -> None:
    manager = TunnelManager(
        "ws://x/api/v1/agent/tunnel", "tok", ["10.0.0.0/24"], ssl_context=None
    )
    manager.set_networks(["10.0.0.0/24", "192.168.4.0/24"])
    assert manager._allowed_networks == ["10.0.0.0/24", "192.168.4.0/24"]


# --- private space the metadata denylist may not have caught up with ----------------------------


@pytest.mark.parametrize("address", ["fd00:dead:beef::1", "100.64.0.7"])
def test_an_approved_name_in_evidence_only_space_is_refused(address: str) -> None:
    """ULA and CGNAT are where every provider parks its metadata endpoint.

    The denylist in agent.dial_guard is hand-maintained, so this is the rule that holds for the
    endpoint a provider stands up tomorrow: ares naming the host is not this agent's evidence.
    """
    client = _client(networks=["10.0.0.0/24"], allowed_hosts={"target.customer.example"})
    _stub_resolver(client, {"target.customer.example": [address]})

    with pytest.raises(Refused, match="no evidence it can reach"):
        asyncio.run(client._approved_addresses("target.customer.example", 443))


def test_evidence_only_space_the_agent_is_registered_on_does_dial() -> None:
    """An estate that really does run on ULA is reachable: its networks are the evidence."""
    client = _client(
        networks=["fd00:dead:beef::/64"], allowed_hosts={"target.customer.example"}
    )
    _stub_resolver(client, {"target.customer.example": ["fd00:dead:beef::1"]})

    assert asyncio.run(client._approved_addresses("target.customer.example", 443)) == [
        "fd00:dead:beef::1"
    ]


# --- the peer does not get to choose this agent's allocations -----------------------------------


def test_an_incoming_message_has_a_ceiling_at_all() -> None:
    """``max_size=None`` turned the websockets cap off, so one message could be any size.

    Every message is assembled into one bytes object before this module's framing runs, so the
    remote end chose the allocation. The ceiling is far above the protocol's real maximum frame.
    """
    assert tunnel._MAX_WS_MESSAGE is not None
    assert tunnel._MAX_WS_MESSAGE > tunnel._HEADER.size + tunnel._RELAY_CHUNK


# --- OPEN_ERR machine codes (3.20.0, ARES-2634) -------------------------------------------------
#
# ares maps the code before the first colon to the SOCKS reply the harness sees, which is how a
# connect scan through the tunnel tells a closed port from a filtered one. Anything else reads as
# "error" there, so an older agent's free text and a newer agent's code both parse.


def _open_err(ws: _RecordingWS) -> tuple[str, str]:
    opcode, _stream, payload = _decode(ws.sent[0])
    assert opcode == _OPEN_ERR
    code, sep, reason = payload.decode("utf-8").partition(": ")
    assert sep, f"OPEN_ERR carries no code: {payload!r}"
    return code, reason


def _failing_connect(errors: dict[str, BaseException]):
    async def fake_open_connection(host: str, port: int):
        raise errors[host]

    return fake_open_connection


def test_a_destination_this_agent_will_not_dial_is_denied() -> None:
    client, ws = _client_with_ws()
    asyncio.run(client._open(9, json.dumps({"host": "8.8.8.8", "port": 53}).encode()))
    code, reason = _open_err(ws)
    assert code == "denied"
    assert "registered networks" in reason


def test_a_name_that_does_not_resolve_is_a_dns_failure() -> None:
    client, ws = _client_with_ws({"gone.internal"})

    async def resolve(host: str, port: int) -> list[str]:
        raise tunnel.Unresolved(f"{host} did not resolve on this agent: NXDOMAIN")

    client._resolve = resolve  # type: ignore[method-assign]
    asyncio.run(client._open(3, json.dumps({"host": "gone.internal", "port": 80}).encode()))
    assert _open_err(ws)[0] == "dns_failure"


def test_a_malformed_open_is_an_error() -> None:
    client, ws = _client_with_ws()
    asyncio.run(client._open(5, b"not json at all"))
    assert _open_err(ws)[0] == "error"


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        pytest.param(ConnectionRefusedError(111, "Connection refused"), "refused", id="rst"),
        pytest.param(TimeoutError(), "timeout", id="silence"),
        pytest.param(OSError(errno.ENETUNREACH, "unreachable"), "net_unreachable", id="net"),
        pytest.param(OSError(errno.EHOSTUNREACH, "no route"), "host_unreachable", id="host"),
        pytest.param(OSError(errno.EADDRNOTAVAIL, "Cannot assign"), "error", id="other"),
    ],
)
def test_a_failed_dial_says_what_the_socket_said(
    monkeypatch: pytest.MonkeyPatch, exc: BaseException, code: str
) -> None:
    client, ws = _client_with_ws()
    monkeypatch.setattr(asyncio, "open_connection", _failing_connect({"10.0.0.5": exc}))
    asyncio.run(client._open(7, json.dumps({"host": "10.0.0.5", "port": 445}).encode()))
    assert _open_err(ws)[0] == code


def test_several_addresses_report_the_most_informative_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Silence on one record and an RST on the next: the RST is what says a host is there."""
    client, ws = _client_with_ws({"db.internal"})
    _stub_resolver(client, {"db.internal": ["203.0.113.10", "203.0.113.11", "203.0.113.12"]})
    monkeypatch.setattr(
        asyncio,
        "open_connection",
        _failing_connect(
            {
                "203.0.113.10": TimeoutError(),
                "203.0.113.11": OSError(errno.EHOSTUNREACH, "No route to host"),
                "203.0.113.12": ConnectionRefusedError(111, "Connection refused"),
            }
        ),
    )
    asyncio.run(client._open(8, json.dumps({"host": "db.internal", "port": 5432}).encode()))
    code, reason = _open_err(ws)
    assert code == "refused"
    assert "203.0.113.10" in reason and "203.0.113.12" in reason  # every address is still named


def test_the_precedence_is_refused_then_host_then_net_then_timeout_then_error() -> None:
    order = [
        tunnel.TunnelDialError.ERROR,
        tunnel.TunnelDialError.TIMEOUT,
        tunnel.TunnelDialError.NET_UNREACHABLE,
        tunnel.TunnelDialError.HOST_UNREACHABLE,
        tunnel.TunnelDialError.REFUSED,
    ]
    for i, expected in enumerate(order):
        assert tunnel.most_informative(order[: i + 1]) is expected
    assert tunnel.most_informative([]) is tunnel.TunnelDialError.ERROR


def test_the_codes_mirror_the_control_plane_vocabulary() -> None:
    # TunnelDialError in ares/domain/network_assessment.py; ares only parses the prefix, so a value
    # spelled differently here would silently read as "error" there.
    assert {code.value for code in tunnel.TunnelDialError} == {
        "refused",
        "timeout",
        "net_unreachable",
        "host_unreachable",
        "denied",
        "dns_failure",
        "error",
    }


def test_a_long_reason_loses_its_tail_never_its_code() -> None:
    client, ws = _client_with_ws()
    asyncio.run(client._fail_open(4, "x" * 5000, code=tunnel.TunnelDialError.TIMEOUT))
    payload = _decode(ws.sent[0])[2].decode("utf-8")
    assert payload.startswith("timeout: ")
    assert len(payload) == tunnel._MAX_ERR_REASON


# --- the ranges of a running Network Assessment (heartbeat scoped_networks, ARES-2634) ----------


def _assessing(ranges: list[str], *, ceiling: bool = False, networks: list[str] | None = None):
    """A manager that has heard ``ranges`` on a beat, and a client sharing its state."""
    manager = TunnelManager(
        "ws://x/api/v1/agent/tunnel",
        "tok",
        networks if networks is not None else ["10.0.0.0/24"],
        ssl_context=None,
        networks_are_ceiling=ceiling,
    )
    manager.sync(False, scoped_networks=ranges)
    client = TunnelClient(
        "ws://x/api/v1/agent/tunnel",
        "tok",
        manager._allowed_networks,
        manager._allowed_hosts,
        scoped_networks=manager._scoped_networks,
        ssl_context=None,
        networks_are_ceiling=ceiling,
    )
    return manager, client


def test_a_literal_in_an_assessed_range_is_dialable_outside_the_detected_networks() -> None:
    _, client = _assessing(["172.20.0.0/16"])
    assert asyncio.run(client._approved_addresses("172.20.4.9", 445)) == ["172.20.4.9"]


def test_an_assessed_range_widens_literals_and_never_names() -> None:
    _, client = _assessing(["172.20.0.0/16"])
    _stub_resolver(client, {"files.corp.local": ["172.20.4.9"]})
    with pytest.raises(Refused):
        asyncio.run(client._approved_addresses("files.corp.local", 445))


def test_a_cgnat_assessed_range_is_dialable_but_its_metadata_endpoint_never_is() -> None:
    """CGNAT needs local evidence on every other route; an assessed range is held to the same
    private-space rule as the survey's reach test instead, and the dial guard still refuses the
    metadata endpoint that lives there."""
    _, client = _assessing(["100.100.0.0/16"])
    assert asyncio.run(client._approved_addresses("100.100.7.1", 22)) == ["100.100.7.1"]
    with pytest.raises(Refused, match="cloud metadata"):
        asyncio.run(client._approved_addresses("100.100.100.200", 80))


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("203.0.113.0/24", id="public"),
        pytest.param("0.0.0.0/0", id="everything"),
        pytest.param("169.254.0.0/16", id="link-local"),
        pytest.param("fd00::/8", id="ipv6"),
        pytest.param("not-a-cidr", id="junk"),
    ],
)
def test_a_range_outside_private_ipv4_is_refused_on_arrival(value: str) -> None:
    manager, client = _assessing([value])
    assert manager._scoped_networks == []
    assert value in manager._refused_scoped_networks


def test_ares_networks_stays_the_ceiling_for_assessed_ranges() -> None:
    manager, client = _assessing(
        ["10.0.1.0/24", "10.0.0.0/16"], ceiling=True, networks=["10.0.1.0/24"]
    )
    # the range inside the pin is kept; the supernet asks for everything else in it too
    assert manager._scoped_networks == [ipaddress.ip_network("10.0.1.0/24")]
    assert "ARES_NETWORKS" in manager._refused_scoped_networks["10.0.0.0/16"]
    with pytest.raises(Refused):
        asyncio.run(client._approved_addresses("10.0.2.5", 445))


def test_each_beat_replaces_the_assessed_ranges_and_a_beat_without_them_clears_them() -> None:
    manager, client = _assessing(["10.20.0.0/16"])
    shared = manager._scoped_networks

    manager.sync(False, scoped_networks=["10.30.0.0/16"])
    assert shared is manager._scoped_networks  # the live client holds this same list
    assert shared == [ipaddress.ip_network("10.30.0.0/16")]
    with pytest.raises(Refused):
        asyncio.run(client._approved_addresses("10.20.1.1", 445))  # the old range is gone

    manager.sync(False)  # a beat that names none (nothing running, or an older control plane)
    assert shared == []
    with pytest.raises(Refused):
        asyncio.run(client._approved_addresses("10.30.1.1", 445))
