"""Network auto-detection: report real RFC1918 LANs, never virtual/VPN ranges."""

from __future__ import annotations

import ipaddress
import logging

import pytest

from agent.netdetect import (
    DEFAULT_SCOPE,
    REACHABLE_SCOPE,
    VALID_SCOPES,
    _RFC1918,
    apply_scope,
    docker_networks_from_interfaces,
    host_all_targets,
    networks_from_interfaces,
    scan_targets,
)


def test_reports_real_lan_collapsed_to_covering_cidr() -> None:
    nets = networks_from_interfaces([("eth0", "192.168.1.37", 24)])
    assert nets == ["192.168.1.0/24"]


def test_excludes_docker_bridge_and_virtual_interfaces() -> None:
    rows = [
        ("docker0", "172.17.0.1", 16),
        ("br-abc123", "172.18.0.1", 16),
        ("veth9f2", "172.19.0.2", 16),
        ("eth0", "10.10.5.20", 24),
    ]
    assert networks_from_interfaces(rows) == ["10.10.5.0/24"]


def test_excludes_loopback_link_local_and_vpn_interfaces() -> None:
    rows = [
        ("lo", "127.0.0.1", 8),
        ("eth0", "169.254.1.1", 16),  # link-local
        ("wg0", "10.200.0.7", 16),  # a VPN interface, skipped by name
        ("eth1", "10.0.0.5", 24),
    ]
    assert networks_from_interfaces(rows) == ["10.0.0.0/24"]


def test_excludes_public_addresses() -> None:
    assert networks_from_interfaces([("eth0", "8.8.8.8", 24)]) == []


def test_dedupes_multiple_addresses_on_same_subnet() -> None:
    rows = [("eth0", "192.168.1.10", 24), ("eth0", "192.168.1.11", 24)]
    assert networks_from_interfaces(rows) == ["192.168.1.0/24"]


# --- scope widening (scan_targets / apply_scope) ------------------------------------------------


def test_supernet16_widens_attached_subnet_to_its_slash16() -> None:
    assert apply_scope(["192.168.1.0/24"], "supernet16") == ["192.168.0.0/16"]


def test_supernet16_collapses_subnets_that_share_a_slash16() -> None:
    # two /24s in the same /16 widen to one covering /16, not two duplicates.
    assert apply_scope(["10.5.3.0/24", "10.5.4.0/24"], "supernet16") == ["10.5.0.0/16"]


def test_supernet16_keeps_a_prefix_already_broader_than_slash16() -> None:
    assert apply_scope(["10.0.0.0/8"], "supernet16") == ["10.0.0.0/8"]


def test_attached_scope_keeps_interface_prefixes() -> None:
    assert apply_scope(["192.168.1.0/24"], "attached") == ["192.168.1.0/24"]


def test_rfc1918_scope_scans_all_private_space() -> None:
    assert apply_scope([], "rfc1918") == ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def test_unknown_scope_falls_back_to_supernet16() -> None:
    assert apply_scope(["192.168.1.0/24"], "not-a-scope") == ["192.168.0.0/16"]


# --- host-all scope (docker bridges + loopback, for host-networked containers) ------------------


def test_docker_networks_returns_bridge_subnets_only() -> None:
    # given the LAN, docker0, a compose bridge and loopback; when we ask for docker subnets; then
    # only the two bridge networks come back.
    rows = [
        ("eth0", "192.168.1.10", 24),
        ("docker0", "172.17.0.1", 16),
        ("br-abc123", "172.18.0.1", 16),
        ("lo", "127.0.0.1", 8),
    ]
    assert docker_networks_from_interfaces(rows) == ["172.17.0.0/16", "172.18.0.0/16"]


def test_host_all_folds_in_loopback_lan_and_docker() -> None:
    # a host-networked container's view: host-all sweeps the loopback, the LAN widened to /16, and
    # the docker bridge subnet.
    rows = [("eth0", "192.168.1.10", 24), ("docker0", "172.17.0.1", 16)]
    assert host_all_targets(rows) == ["127.0.0.1/32", "172.17.0.0/16", "192.168.0.0/16"]


def test_host_all_without_docker_is_just_loopback_and_lan() -> None:
    # no bridge present (agent not on a docker host) -> loopback + the widened LAN, nothing else.
    assert host_all_targets([("eth0", "10.2.3.4", 24)]) == ["10.2.0.0/16", "127.0.0.1/32"]


# --- the "reachable" scope (resolved a level up, in agent.main) ---------------------------------


def test_reachable_resolves_here_to_the_attached_subnets_widened(monkeypatch) -> None:
    """``reachable`` needs to probe the network, so it is async and lives in agent.reachability.

    What it resolves to HERE is the supernet16 base it builds on, which matters because it means
    this function still answers usefully when the widening is skipped or fails: the agent falls
    back to what it used to do rather than to nothing.
    """
    monkeypatch.setattr("agent.netdetect.detect_networks", lambda: ["172.23.104.0/24"])
    assert scan_targets(REACHABLE_SCOPE) == ["172.23.0.0/16"]


def test_the_fallback_scope_is_not_the_agents_default_scope() -> None:
    """Two names because they answer different questions, and collapsing them would be a bug.

    DEFAULT_SCOPE is what apply_scope falls back to for a value it does not understand; the agent's
    own default is "reachable". If an unknown ARES_SCAN_SCOPE fell back to "reachable" it would
    silently start probing a customer's private space over a typo.
    """
    assert DEFAULT_SCOPE == "supernet16"
    assert REACHABLE_SCOPE != DEFAULT_SCOPE


def test_an_unknown_scope_still_falls_back_to_supernet16_not_to_reachable() -> None:
    assert apply_scope(["192.168.1.0/24"], "no-such-scope") == ["192.168.0.0/16"]


# --- detection only ever advertises inside RFC1918 ----------------------------------------------
#
# The interface address and netmask are read from `ip addr` / `ifconfig`, so on a host-networked
# agent they are whatever the segment's DHCP server said. `is_private` used to be the only gate,
# and it answers True for the documentation, benchmarking and reserved ranges too, so a rogue
# offer of 203.0.113.5/24 was accepted as an internal LAN and then widened to a routable /16.


# an interface row in each range `is_private` wrongly accepted, with its old widened result
_SPECIAL_USE_ROWS = [
    ("eth0", "203.0.113.5", 24),  # TEST-NET-3, used to widen to public APNIC space
    ("eth0", "198.51.100.5", 24),  # TEST-NET-2, used to widen to public ARIN space
    ("eth0", "192.0.2.5", 24),  # TEST-NET-1
    ("eth0", "240.1.2.3", 8),  # reserved for future use
    ("eth0", "0.5.6.7", 8),  # "this host on this network"
    ("eth0", "198.18.0.5", 15),  # benchmarking
    ("eth0", "100.64.0.5", 10),  # CGNAT, where one cloud parks its metadata service
]


def _targets(rows: list[tuple[str, str, int]], scope: str) -> list[str]:
    """``scan_targets`` with the interface rows injected: it reads the real host otherwise."""
    if scope == "host-all":
        return host_all_targets(rows)
    if scope == REACHABLE_SCOPE:
        scope = DEFAULT_SCOPE
    return apply_scope(networks_from_interfaces(rows), scope)


def _expected_from_constants(scope: str) -> list[str]:
    """What a scope yields when every interface row was discarded: its own constants, nothing else."""
    if scope == "rfc1918":
        return list(_RFC1918)
    if scope == "host-all":
        return ["127.0.0.1/32"]  # the one deliberate address outside private space
    return []


@pytest.mark.parametrize(("iface", "ip", "prefix"), _SPECIAL_USE_ROWS)
def test_a_special_use_interface_address_is_not_an_internal_lan(
    iface: str, ip: str, prefix: int
) -> None:
    assert networks_from_interfaces([(iface, ip, prefix)]) == []
    assert docker_networks_from_interfaces([("docker0", ip, prefix)]) == []


@pytest.mark.parametrize(("iface", "ip", "prefix"), _SPECIAL_USE_ROWS)
def test_nothing_special_use_survives_widening_into_a_scan_target(
    iface: str, ip: str, prefix: int
) -> None:
    """The second half of the bug: the widening step had no check of its own.

    203.0.113.0/24 passed the old private test and ``supernet16`` took it up to 203.0.0.0/16,
    which is routable public space the agent would then sweep.
    """
    for scope in (*VALID_SCOPES, "host-all", REACHABLE_SCOPE):
        assert _targets([(iface, ip, prefix)], scope) == _expected_from_constants(scope)


def test_a_real_lan_beside_a_poisoned_row_still_works() -> None:
    """Dropping the bad row must not cost the good one: the agent still has a job to do."""
    rows = [("eth0", "203.0.113.5", 24), ("eth1", "10.10.5.20", 24)]
    assert networks_from_interfaces(rows) == ["10.10.5.0/24"]
    assert _targets(rows, "supernet16") == ["10.10.0.0/16"]


def test_every_cidr_any_scope_returns_is_inside_private_space() -> None:
    """The invariant the finding asks for, over every scope and a mixed, hostile interface list.

    Loopback is the single exception and only ``host-all`` produces it, which is an operator
    asking for exactly that by running the container on the host's network.
    """
    rows = [*_SPECIAL_USE_ROWS, ("eth9", "192.168.4.7", 24), ("docker0", "172.17.0.1", 16)]
    allowed = [ipaddress.ip_network(c) for c in _RFC1918]
    for scope in (*VALID_SCOPES, "host-all", REACHABLE_SCOPE, "nonsense-scope"):
        for cidr in _targets(rows, scope):
            net = ipaddress.ip_network(cidr)
            if str(net) == "127.0.0.1/32":
                assert scope == "host-all"
                continue
            assert net.is_global is False, f"{scope} put {cidr} in scope"
            assert any(net.subnet_of(a) for a in allowed), f"{scope} put {cidr} in scope"


def test_a_dropped_network_says_so_rather_than_vanishing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An operator who expected to scan it needs to know why nothing happened."""
    with caplog.at_level(logging.WARNING, logger="ares.agent.netdetect"):
        assert apply_scope(["203.0.113.0/24"], "attached") == []
    assert "203.0.113.0/24" in caplog.text


def test_a_caller_supplied_network_outside_private_space_is_dropped_too() -> None:
    """apply_scope is a public helper, so its input has not always been through the row filter."""
    assert apply_scope(["8.8.8.0/24", "10.0.0.0/24"], "supernet16") == ["10.0.0.0/16"]
