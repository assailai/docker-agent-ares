"""When the agent next owes a reachability probe.

The table below is the whole of the "Rescan automatically" contract on the agent side, so it is
pinned case by case: no probe at all while the setting is off, an install included, one at once for
an agent that never probed with it on, a failed probe retried on the interval rather than in a loop,
and ARES_REACH_REFRESH_SECONDS=0 still meaning no re-detection.
"""

from __future__ import annotations

import pytest

from agent.reach_schedule import probe_delay

# the default ARES_REACH_REFRESH_SECONDS: six hours
_INTERVAL = 21_600
# an arbitrary fixed wall clock; only the offsets from it matter
_NOW = 1_760_000_000.0
# seconds since a recent probe, well inside the interval
_PROBED_AGO = 100


@pytest.mark.parametrize(
    ("auto_rescan", "probed_at", "interval", "expected"),
    [
        # given rescans off, then never: not at install, and not however old the last look is
        pytest.param(False, None, _INTERVAL, None, id="off-never-probed-never"),
        pytest.param(False, None, 0, None, id="off-never-probed-single-pass-never"),
        pytest.param(False, _NOW - 10 * _INTERVAL, _INTERVAL, None, id="off-stale-never"),
        # given rescans on and nothing ever probed, then now, single pass or not
        pytest.param(True, None, _INTERVAL, 0.0, id="on-never-probed-now"),
        pytest.param(True, None, 0, 0.0, id="on-never-probed-single-pass-now"),
        # given rescans on, then probe once the last look, or failed attempt, is older than the
        # interval: a failing probe must not become a stream of connects
        pytest.param(
            True,
            _NOW - _PROBED_AGO,
            _INTERVAL,
            _INTERVAL - _PROBED_AGO,
            id="on-recent-waits-out-the-interval",
        ),
        pytest.param(True, _NOW - _INTERVAL, _INTERVAL, 0.0, id="on-due-now"),
        pytest.param(True, _NOW - 3 * _INTERVAL, _INTERVAL, 0.0, id="on-overdue-now"),
        # given ARES_REACH_REFRESH_SECONDS=0 and a look already made, then no re-detection
        pytest.param(True, _NOW - 3 * _INTERVAL, 0, None, id="on-single-pass-made-never"),
    ],
)
def test_probe_delay(
    auto_rescan: bool,
    probed_at: float | None,
    interval: int,
    expected: float | None,
) -> None:
    """Given the setting, the last attempt and the interval; when the loop asks for its next probe; then it gets the row's delay (0 is now, None is none owed)."""
    assert (
        probe_delay(
            auto_rescan=auto_rescan,
            probed_at=probed_at,
            now=_NOW,
            interval=interval,
        )
        == expected
    )
