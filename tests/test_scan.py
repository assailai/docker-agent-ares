"""Portable scanner: two-phase host discovery, chunking, and live progress/streaming.

Most tests drive a fake ``_connect`` so the topology (which host:port is open / refused / dead)
is deterministic and independent of whatever happens to listen on the test machine.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging

import pytest

from agent import scan
from agent.scan import scan_cidr


def _fake_connect(topology: dict[tuple[str, int], str], *, probed: list[tuple[str, int]] | None = None):
    """A ``scan._connect`` replacement returning a scripted state per (ip, port).

    ``topology`` maps (ip, port) -> "open" | "closed"; anything absent is "down". When ``probed``
    is supplied, every attempted (ip, port) is appended so a test can assert what got probed.
    """

    async def _connect(ip: str, port: int, timeout: float) -> str:
        if probed is not None:
            probed.append((ip, port))
        return topology.get((ip, port), "down")

    return _connect


# --- real-socket smoke tests (the original behavioural contract) --------------------------------


@pytest.mark.asyncio
async def test_scan_detects_an_open_port() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        hits = await scan_cidr("127.0.0.1/32", [port], timeout=1.0)
    finally:
        server.close()
        await server.wait_closed()

    assert len(hits) == 1
    assert hits[0]["ip"] == "127.0.0.1"
    assert hits[0]["port"] == port
    assert hits[0]["protocol"] == "tcp"


@pytest.mark.asyncio
async def test_scan_reports_nothing_on_a_closed_port() -> None:
    # port 1 is virtually never listening on loopback.
    assert await scan_cidr("127.0.0.1/32", [1], timeout=0.5) == []


# --- two-phase behaviour ------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dead_hosts_are_not_port_swept(monkeypatch: pytest.MonkeyPatch) -> None:
    # 10.0.0.1 answers (port 80 open); 10.0.0.2 is silent. The full port sweep must touch the live
    # host only -- the dead host costs a handful of discovery probes and nothing more.
    probed: list[tuple[str, int]] = []
    topology = {("10.0.0.1", 80): "open", ("10.0.0.1", 3306): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology, probed=probed))

    hits = await scan_cidr("10.0.0.0/30", [80, 3306, 5432])

    hit_keys = {(h["ip"], h["port"]) for h in hits}
    assert hit_keys == {("10.0.0.1", 80), ("10.0.0.1", 3306)}
    # the live host was swept for the requested non-discovery ports...
    assert ("10.0.0.1", 3306) in probed and ("10.0.0.1", 5432) in probed
    # ...but the dead host was never swept for them.
    assert ("10.0.0.2", 3306) not in probed and ("10.0.0.2", 5432) not in probed


@pytest.mark.asyncio
async def test_refused_port_counts_as_alive(monkeypatch: pytest.MonkeyPatch) -> None:
    # a refused (RST) discovery port means the host is up even though nothing is listening there,
    # so the host is still port-swept.
    probed: list[tuple[str, int]] = []
    topology = {("10.0.0.1", 22): "closed"}  # refused, not open
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology, probed=probed))

    hits = await scan_cidr("10.0.0.1/32", [3306])

    assert hits == []  # nothing was actually open
    assert ("10.0.0.1", 3306) in probed  # but liveness (via refused) triggered the sweep


@pytest.mark.asyncio
async def test_unreachable_host_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    probed: list[tuple[str, int]] = []
    monkeypatch.setattr(scan, "_connect", _fake_connect({}, probed=probed))  # everything "down"

    hits = await scan_cidr("10.0.0.1/32", [3306])

    assert hits == []
    assert ("10.0.0.1", 3306) not in probed  # a dead host is never swept


@pytest.mark.asyncio
async def test_open_discovery_port_reported_only_when_requested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 8080 is a discovery port. It drives liveness always, but is a *finding* only when requested.
    topology = {("10.0.0.1", 8080): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))

    without = await scan_cidr("10.0.0.1/32", [3306])
    with_it = await scan_cidr("10.0.0.1/32", [3306, 8080])

    assert without == []  # 8080 open but not requested -> liveness only, not reported
    assert {(h["ip"], h["port"]) for h in with_it} == {("10.0.0.1", 8080)}


# --- chunking + progress + streaming ------------------------------------------------------------


def test_plan_chunks_splits_and_caps() -> None:
    chunks, total = scan._plan_chunks("10.0.0.0/16", chunk_prefix=24, max_hosts=10**9)
    assert len(chunks) == 256
    assert total == 256 * 254

    capped_chunks, capped_total = scan._plan_chunks("10.0.0.0/16", chunk_prefix=24, max_hosts=500)
    assert len(capped_chunks) == 1  # a second /24 would exceed 500 hosts
    assert capped_total == 254


@pytest.mark.asyncio
async def test_finds_live_hosts_across_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    # one live host in each /24 of a /23 -- both must be found when the range is chunked.
    topology = {("10.0.0.5", 80): "open", ("10.0.1.5", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))

    hits = await scan_cidr("10.0.0.0/23", [80], chunk_prefix=24)

    assert {(h["ip"], h["port"]) for h in hits} == {("10.0.0.5", 80), ("10.0.1.5", 80)}


@pytest.mark.asyncio
async def test_progress_is_monotonic_and_completes(monkeypatch: pytest.MonkeyPatch) -> None:
    topology = {("10.0.0.5", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))
    seen: list[int] = []

    async def _on_progress(pct: int) -> None:
        seen.append(pct)

    await scan_cidr("10.0.0.0/24", [80], on_progress=_on_progress)

    assert seen == sorted(seen)  # never goes backwards
    assert seen[-1] == 100  # always finishes at 100
    assert all(0 <= p <= 100 for p in seen)


@pytest.mark.asyncio
async def test_streamed_hosts_union_to_final_result(monkeypatch: pytest.MonkeyPatch) -> None:
    topology = {("10.0.0.5", 80): "open", ("10.0.1.7", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))
    streamed: list[dict] = []

    async def _on_hosts(chunk: list[dict]) -> None:
        streamed.extend(chunk)

    final = await scan_cidr("10.0.0.0/23", [80], chunk_prefix=24, on_hosts=_on_hosts)

    streamed_keys = {(h["ip"], h["port"]) for h in streamed}
    final_keys = {(h["ip"], h["port"]) for h in final}
    assert streamed_keys == final_keys  # everything reported live also appears in the final list
    assert len(streamed) == len(final)  # and nothing was streamed twice


@pytest.mark.asyncio
async def test_budget_stops_scanning_early(monkeypatch: pytest.MonkeyPatch) -> None:
    # a zero-second budget means the very first chunk boundary check trips: no chunk runs.
    probed: list[tuple[str, int]] = []
    monkeypatch.setattr(scan, "_connect", _fake_connect({("10.0.0.5", 80): "open"}, probed=probed))

    hits = await scan_cidr("10.0.0.0/16", [80], budget_seconds=0.0)

    assert hits == []
    assert probed == []  # budget exhausted before any probing began


def test_every_swept_port_is_labelled() -> None:
    """An unlabelled port reads as "unknown", which the naming pass treats as fair game.

    That is the coupling between the two lists: widen the sweep without saying what the new ports
    are, and the fallback starts sending TLS handshakes and GETs to whatever they turn out to be.
    A routing daemon or an rlogin service has no business receiving either.
    """
    unlabelled = sorted(p for p in scan.TOP_PORTS if p not in scan._COMMON_SERVICES)
    assert unlabelled == [], f"swept but unlabelled: {unlabelled}"


def test_the_sweep_list_has_no_duplicates() -> None:
    assert len(scan.TOP_PORTS) == len(set(scan.TOP_PORTS))


# --- phase 3: identity ---------------------------------------------------------------------------


class _StubProbe:
    """Stands in for IdentityProbe: records what it was asked, returns scripted evidence."""

    def __init__(self, evidence: dict[str, dict] | None = None, delay: float = 0.0) -> None:
        self.seen: list[tuple[str, frozenset[int]]] = []
        self._evidence = evidence or {}
        self._delay = delay

    async def run(self, ip: str, open_ports: set[int]):
        self.seen.append((ip, frozenset(open_ports)))
        if self._delay:
            await asyncio.sleep(self._delay)
        return _StubEvidence(ip, self._evidence.get(ip))


class _StubEvidence:
    def __init__(self, ip: str, payload: dict | None) -> None:
        self._ip = ip
        self._payload = payload

    def is_empty(self) -> bool:
        return self._payload is None

    def as_payload(self) -> dict:
        return {"ip": self._ip, **(self._payload or {})}


@pytest.mark.asyncio
async def test_naming_is_per_host_and_only_where_something_is_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One probe per host, told every port that answered, and only for hosts exposing a service.

    10.0.0.9 refuses, which phase 1 correctly counts as alive, but it exposes nothing for ares to
    attach a name to: a discovered-asset row exists per (host, port), so naming it would spend a
    PTR and a NetBIOS query on evidence that is dropped on ingest.
    """
    topology = {
        ("10.0.0.5", 80): "open",
        ("10.0.0.5", 443): "open",
        ("10.0.0.5", 22): "open",
        ("10.0.0.9", 80): "closed",
    }
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))
    probe = _StubProbe()

    await scan_cidr("10.0.0.0/24", [80, 443, 22], identity=probe)

    seen = dict(probe.seen)
    assert set(seen) == {"10.0.0.5"}
    assert seen["10.0.0.5"] == frozenset({80, 443, 22})  # one probe, all three ports


@pytest.mark.asyncio
async def test_identity_is_streamed_on_its_own_callback(monkeypatch: pytest.MonkeyPatch) -> None:
    # naming rides a separate callback from the port hits: the hits are already on their way and
    # must not wait for a slower, entirely optional signal.
    monkeypatch.setattr(scan, "_connect", _fake_connect({("10.0.0.5", 80): "open"}))
    probe = _StubProbe({"10.0.0.5": {"ptr_name": "web-01.corp"}})
    hosts: list[dict] = []
    identity: list[dict] = []

    async def _on_hosts(chunk: list[dict]) -> None:
        hosts.extend(chunk)

    async def _on_identity(chunk: list[dict]) -> None:
        identity.extend(chunk)

    await scan_cidr(
        "10.0.0.0/24", [80], identity=probe, on_hosts=_on_hosts, on_identity=_on_identity
    )

    assert [h["ip"] for h in hosts] == ["10.0.0.5"]
    assert identity == [{"ip": "10.0.0.5", "ptr_name": "web-01.corp"}]


@pytest.mark.asyncio
async def test_hosts_that_say_nothing_are_not_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    # empty evidence is not worth a row on a report that already carries hundreds of hosts.
    monkeypatch.setattr(scan, "_connect", _fake_connect({("10.0.0.5", 80): "open"}))
    identity: list[dict] = []

    async def _on_identity(chunk: list[dict]) -> None:
        identity.extend(chunk)

    await scan_cidr("10.0.0.0/24", [80], identity=_StubProbe(), on_identity=_on_identity)
    assert identity == []


@pytest.mark.asyncio
async def test_no_identity_probe_means_no_phase_three(monkeypatch: pytest.MonkeyPatch) -> None:
    # the default, and an agent with ARES_IDENTIFY=false, must behave exactly as before.
    monkeypatch.setattr(scan, "_connect", _fake_connect({("10.0.0.5", 80): "open"}))
    identity: list[dict] = []

    async def _on_identity(chunk: list[dict]) -> None:
        identity.extend(chunk)

    hits = await scan_cidr("10.0.0.0/24", [80], on_identity=_on_identity)
    assert [h["ip"] for h in hits] == ["10.0.0.5"]
    assert identity == []


@pytest.mark.asyncio
async def test_a_failing_identity_probe_never_costs_the_port_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Exploding:
        async def run(self, ip: str, open_ports: set[int]):
            raise RuntimeError("probe exploded")

    monkeypatch.setattr(scan, "_connect", _fake_connect({("10.0.0.5", 80): "open"}))
    hits = await scan_cidr("10.0.0.0/24", [80], identity=_Exploding())
    assert [(h["ip"], h["port"]) for h in hits] == [("10.0.0.5", 80)]


@pytest.mark.asyncio
async def test_naming_runs_once_after_the_whole_sweep(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every port result is reported before any name is.

    This is what keeps naming's cost proportional to the number of live hosts instead of the
    number of /24s. Doing it per chunk serialises it behind the next chunk's sweep, so a /16 pays
    for it 256 times over; that regression is invisible in the results and only shows up as a scan
    that takes minutes longer, hence pinning the ordering here.
    """
    topology = {("10.0.0.5", 80): "open", ("10.0.1.5", 80): "open", ("10.0.2.5", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))
    probe = _StubProbe({ip: {"ptr_name": ip} for ip, _ in topology})
    order: list[str] = []

    async def _on_hosts(chunk: list[dict]) -> None:
        order.extend(f"ports:{h['ip']}" for h in chunk)

    async def _on_identity(chunk: list[dict]) -> None:
        order.extend(f"name:{e['ip']}" for e in chunk)

    await scan_cidr(
        "10.0.0.0/22",
        [80],
        chunk_prefix=24,
        identity=probe,
        on_hosts=_on_hosts,
        on_identity=_on_identity,
    )

    kinds = [entry.split(":")[0] for entry in order]
    assert kinds == ["ports"] * 3 + ["name"] * 3, order


@pytest.mark.asyncio
async def test_naming_budget_stops_partway_but_not_the_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # once the allowance is spent the remaining hosts report their ports with no name, rather than
    # the scan itself slowing down or stopping. Batch size of 1 so the budget is checked per host.
    topology = {("10.0.0.5", 80): "open", ("10.0.0.6", 80): "open", ("10.0.0.7", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))
    monkeypatch.setattr(scan, "_IDENTITY_BATCH", 1)
    probe = _StubProbe({ip: {"ptr_name": ip} for ip, _ in topology}, delay=0.05)
    identity: list[dict] = []

    async def _on_identity(chunk: list[dict]) -> None:
        identity.extend(chunk)

    # an allowance smaller than three probes, so naming gives up before the last host
    hits = await scan_cidr(
        "10.0.0.0/24", [80], budget_seconds=0.4, identity=probe, on_identity=_on_identity
    )

    assert {h["ip"] for h in hits} == {"10.0.0.5", "10.0.0.6", "10.0.0.7"}  # all ports reported
    assert 0 < len(identity) < 3, identity  # some named, not all


# --- what a task may ask for --------------------------------------------------------------------
#
# tool_config.ports and timeout_seconds arrive from the control plane and used to be forwarded
# verbatim. The per-host sweep built one Task per port before any of them ran, so the memory cost
# tracked the length of the list rather than the concurrency, and a long enough list OOM-killed
# the agent, which restarted straight into the same task.

# ports no discovery probe touches, so these tests see the sweep alone
_SWEEP_ONLY = list(range(1000, 1064))


async def _accepts_everything(ip: str, port: int, timeout: float) -> str:
    """A middlebox that completes every handshake it is offered."""
    return "open"


def test_ports_defaults_when_a_task_names_none() -> None:
    assert scan.validate_ports(None) == list(scan.DEFAULT_PORTS)


def test_ports_keeps_the_order_a_reader_of_the_task_sees_and_drops_repeats() -> None:
    assert scan.validate_ports([443, 80, 443, 22]) == [443, 80, 22]


@pytest.mark.parametrize(
    ("ports", "why"),
    [
        ("80,443", "a string is not a list of ports"),
        ([80, "443"], "one bad element is enough"),
        ([80, None], "None is not a port"),
        ([80, True], "bool is an int subclass and True would become port 1"),
        ([80, 1.5], "a float is not a port"),
        ([0], "0 is not a port"),
        ([65536], "65536 is not a port"),
        ([-1], "negative is not a port"),
    ],
)
def test_a_task_that_asks_for_something_that_is_not_a_port_is_refused(
    ports: object, why: str
) -> None:
    with pytest.raises(scan.TaskConfigError):
        scan.validate_ports(ports)


def test_an_empty_port_list_means_the_defaults_like_none_does() -> None:
    # scan_cidr already treats [] as the defaults, and ares-v2 forwards scan_config["ports"]
    # unvalidated, so an empty list reaching validate_ports selects the defaults rather than
    # failing every scan (one behaviour across both, not two that drift).
    assert scan.validate_ports([]) == list(scan.DEFAULT_PORTS)


def test_a_port_list_longer_than_the_port_space_is_refused() -> None:
    """The one that mattered: the list is attacker-influenced and nothing bounded its length.

    There are only 65535 ports, so this refuses nothing a real scan could want.
    """
    with pytest.raises(scan.TaskConfigError) as refusal:
        scan.validate_ports([80] * (scan.MAX_PORTS + 1))
    assert "65535" in str(refusal.value)


def test_the_whole_port_space_is_still_allowed() -> None:
    assert len(scan.validate_ports(list(range(1, 65536)))) == 65535


@pytest.mark.parametrize("seconds", [0, -1, "60", True, float("nan"), float("inf")])
def test_a_budget_that_is_not_a_positive_finite_number_is_refused(seconds: object) -> None:
    # NaN and Infinity matter on their own: json.loads parses both, and neither is <= 0, so without
    # the finiteness check a task could set an infinite deadline.
    with pytest.raises(scan.TaskConfigError):
        scan.validate_budget(seconds)


def test_a_budget_larger_than_a_day_is_refused() -> None:
    with pytest.raises(scan.TaskConfigError):
        scan.validate_budget(scan.MAX_BUDGET_SECONDS + 1)
    assert scan.validate_budget(scan.MAX_BUDGET_SECONDS) == scan.MAX_BUDGET_SECONDS


def test_no_budget_stays_no_budget() -> None:
    assert scan.validate_budget(None) is None
    assert scan.validate_budget(90) == 90.0


def test_a_connect_timeout_is_clamped_rather_than_refused() -> None:
    """A per-connect timeout is a tuning knob, not a scan's shape, so it is clamped quietly.

    An hour-long connect timeout would hold the whole concurrency budget on dead hosts.
    """
    assert scan.clamp_connect_timeout(3600) == scan.MAX_CONNECT_TIMEOUT
    assert scan.clamp_connect_timeout(0.0) == scan.MIN_CONNECT_TIMEOUT
    assert scan.clamp_connect_timeout(1.5) == 1.5


@pytest.mark.asyncio
async def test_a_sweep_holds_only_its_concurrency_in_flight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The fix is about what exists, not only about what runs: tasks are made as they are needed.

    ``asyncio.gather`` over one coroutine per port materialised every Task up front, so the
    semaphore bounded only how many were dialling and not how many objects were alive.
    """
    peak = 0
    live = 0

    async def _connect(ip: str, port: int, timeout: float) -> str:
        nonlocal peak, live
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0)
        live -= 1
        return "open" if port == 80 else "closed"

    monkeypatch.setattr(scan, "_connect", _connect)
    hits = await scan_cidr("10.0.0.1/32", list(range(1, 400)), concurrency=4)

    assert peak <= 4
    assert [h["port"] for h in hits] == [80]


@pytest.mark.asyncio
async def test_phase_two_sweeps_every_live_host_through_one_chunk_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The sweep pool is per task, not per host: a chunk's live hosts drain ONE shared worklist.

    Before this, ``run_chunk`` started one ``_sweep`` (its own pool) per live host, so a /24 of
    answering hosts held live_hosts x concurrency worker coroutines at once. This checks the
    restructured pool still sweeps each live host's full list and attributes the hit to the right
    host; the dialling stays bounded by the shared semaphore throughout.
    """
    peak = 0
    live = 0

    async def _connect(ip: str, port: int, timeout: float) -> str:
        nonlocal peak, live
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0)
        live -= 1
        if port == 445:
            return "closed"  # a RST still proves the host is up (phase 1 liveness)
        if ip == "10.0.0.3" and port == 1001:
            return "open"
        return "down"

    monkeypatch.setattr(scan, "_connect", _connect)
    hits = await scan_cidr("10.0.0.0/29", _SWEEP_ONLY, concurrency=4)

    assert peak <= 4
    assert [(h["ip"], h["port"]) for h in hits] == [("10.0.0.3", 1001)]


# --- a range-wide responder is one finding, not a million ---------------------------------------


@pytest.mark.asyncio
async def test_a_host_that_accepts_everything_is_reported_once_not_per_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A middlebox that completes every handshake is not running 64 services.

    agent/reachability.py has had this check for the same reason; the task scanner did not, so
    one such device on a scanned range multiplied the whole task's result set by the port count.
    """
    monkeypatch.setattr(scan, "_connect", _accepts_everything)
    hits = await scan_cidr("10.0.0.1/32", _SWEEP_ONLY)

    assert len(hits) == 1
    # port None, not 0: ares-v2 ingests port 0 as a SERVICE on port 0 named "unknown", but there is
    # no service here; None is recorded as a host with no service.
    assert hits[0]["port"] is None
    assert "wholesale" in hits[0]["evidence"]
    assert str(len(_SWEEP_ONLY)) in hits[0]["evidence"]


@pytest.mark.asyncio
async def test_a_wholesale_responder_is_not_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """Naming it would spend a PTR, a TLS handshake and a NetBIOS query per address on an answer
    that says nothing: it accepted every port, so nothing it returns identifies it."""
    asked: list[str] = []

    async def _identify(self, ip: str, open_ports: dict[int, str]) -> dict | None:
        asked.append(ip)
        return None

    monkeypatch.setattr(scan, "_connect", _accepts_everything)
    monkeypatch.setattr(scan._Scan, "_identify", _identify)
    await scan_cidr("10.0.0.1/32", _SWEEP_ONLY, identity=scan.IdentityProbe())

    assert asked == []


@pytest.mark.asyncio
async def test_a_host_with_several_real_services_is_still_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The counterpart: an ordinary server must still be named, which is the risk of the check."""
    asked: list[str] = []

    async def _identify(self, ip: str, open_ports: dict[int, str]) -> dict | None:
        asked.append(ip)
        return None

    # port 80 answers (refused is enough) so phase 1 calls the host alive and phase 2 runs
    topology = {("10.0.0.1", 80): "closed"}
    topology.update({("10.0.0.1", p): "open" for p in (1001, 1002, 1003)})
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))
    monkeypatch.setattr(scan._Scan, "_identify", _identify)
    await scan_cidr("10.0.0.1/32", _SWEEP_ONLY, identity=scan.IdentityProbe())

    assert asked == ["10.0.0.1"]


@pytest.mark.asyncio
async def test_a_host_with_several_real_services_is_still_expanded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ratio has to leave an ordinary server alone, which is the whole risk of the check."""
    open_ports = {1001, 1002, 1003, 1004, 1005}
    topology: dict[tuple[str, int], str] = {("10.0.0.1", 80): "closed"}
    topology.update({("10.0.0.1", p): "open" for p in open_ports})
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))

    hits = await scan_cidr("10.0.0.1/32", _SWEEP_ONLY)
    assert {h["port"] for h in hits} == open_ports


@pytest.mark.asyncio
async def test_a_short_port_list_is_never_called_wholesale(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two of four ports open is an ordinary host; the ratio means nothing on a list that short."""
    topology = {("10.0.0.1", 80): "closed", ("10.0.0.1", 1001): "open", ("10.0.0.1", 1002): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))

    hits = await scan_cidr("10.0.0.1/32", [1001, 1002, 1003, 1004])
    assert {h["port"] for h in hits} == {1001, 1002}


@pytest.mark.asyncio
async def test_results_stop_at_the_ceiling_and_say_so(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The sweep's own ceiling is hosts x ports, which the scanned network decides, not this box.

    Truncation is logged rather than silent, so an operator can narrow the range and see the rest.
    """
    monkeypatch.setattr(scan, "MAX_HITS", 10)
    topology = {(f"10.0.0.{host}", port): "open" for host in range(1, 9) for port in (22, 80)}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))

    with caplog.at_level(logging.WARNING, logger="ares.agent.scan"):
        hits = await scan_cidr("10.0.0.0/28", [22, 80])

    assert len(hits) == 10
    assert "dropping" in caplog.text.lower()


# --- what the Network Assessment survey needs from the sweep (ARES-2634) ------------------------
#
# The survey reports closed and filtered ports, sweeps small ranges without the liveness pass, and
# never dials an excluded address. None of that may change what the discovery scan reports.


@pytest.mark.asyncio
async def test_every_probe_is_classified_for_an_observer_and_the_hits_do_not_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a host with one open, one refused and one silent requested port
    topology = {("10.0.0.1", 80): "open", ("10.0.0.1", 3306): "closed"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology))
    seen: list[tuple[str, int, str]] = []

    # when the same range is swept with and without an observer
    plain = await scan_cidr("10.0.0.1/32", [80, 3306, 5432])
    observed = await scan_cidr(
        "10.0.0.1/32",
        [80, 3306, 5432],
        on_probe=lambda ip, port, state: seen.append((ip, port, state)),
    )

    # then the observer hears every classification, refused and silent included...
    states = {(ip, port): state for ip, port, state in seen}
    assert states[("10.0.0.1", 80)] == "open"
    assert states[("10.0.0.1", 3306)] == "closed"
    assert states[("10.0.0.1", 5432)] == "down"
    # ...and the result is exactly what the discovery scan has always reported: open ports only
    assert observed == plain
    assert {(h["ip"], h["port"]) for h in observed} == {("10.0.0.1", 80)}


@pytest.mark.asyncio
async def test_skipping_liveness_sweeps_every_address_with_the_whole_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # given a host that drops every liveness port and serves one other port
    probed: list[tuple[str, int]] = []
    topology = {("10.0.0.2", 5432): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology, probed=probed))

    # when the range is swept with and without the liveness pass
    with_liveness = await scan_cidr("10.0.0.0/30", [5432])
    probed.clear()
    without = await scan_cidr("10.0.0.0/30", [5432], skip_liveness=True)

    # then only the full sweep finds it, and it dialled each address once per requested port
    # rather than knocking on the liveness ports first
    assert with_liveness == []
    assert {(h["ip"], h["port"]) for h in without} == {("10.0.0.2", 5432)}
    assert sorted(probed) == [("10.0.0.1", 5432), ("10.0.0.2", 5432)]


@pytest.mark.asyncio
async def test_an_excluded_address_is_never_dialled(monkeypatch: pytest.MonkeyPatch) -> None:
    # given a /29 with one excluded host and one excluded /30
    probed: list[tuple[str, int]] = []
    topology = {("10.0.0.1", 80): "open", ("10.0.0.6", 80): "open"}
    monkeypatch.setattr(scan, "_connect", _fake_connect(topology, probed=probed))
    exclude = [ipaddress.ip_network("10.0.0.1/32"), ipaddress.ip_network("10.0.0.4/30")]
    stats = scan.SweepStats()

    # when it is swept, in either liveness mode
    hits = await scan_cidr("10.0.0.0/29", [80], exclude=exclude, stats=stats)
    swept = await scan_cidr("10.0.0.0/29", [80], exclude=exclude, skip_liveness=True)

    # then nothing inside an exclusion was probed, found, or counted
    dialled = {ip for ip, _ in probed}
    assert dialled == {"10.0.0.2", "10.0.0.3"}
    assert hits == [] and swept == []
    assert stats.addresses == 2


@pytest.mark.asyncio
async def test_exclusions_still_let_the_bar_reach_its_end(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan, "_connect", _fake_connect({}))
    seen: list[int] = []

    async def _on_progress(pct: int) -> None:
        seen.append(pct)

    await scan_cidr(
        "10.0.0.0/24",
        [80],
        exclude=[ipaddress.ip_network("10.0.0.0/25")],
        on_progress=_on_progress,
    )

    assert seen == sorted(seen) and seen[-1] == 100


@pytest.mark.asyncio
async def test_stats_count_what_was_swept_and_say_when_the_budget_cut_it_short(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scan, "_connect", _fake_connect({}))
    whole = scan.SweepStats()
    cut = scan.SweepStats()

    await scan_cidr("10.0.0.0/23", [80], chunk_prefix=24, stats=whole)
    await scan_cidr("10.0.0.0/23", [80], chunk_prefix=24, budget_seconds=0.0, stats=cut)

    assert (whole.addresses, whole.stopped_early) == (2 * 254, False)
    assert (cut.addresses, cut.stopped_early) == (0, True)
