"""When the agent next owes a probe of what it can reach.

Kept apart from the loop that runs the probe so the decision can be read, and tested, without an
event loop: the loop in agent.main asks this question on every heartbeat tick and probes when the
answer is 0.

The rules, in the order they apply:

* **Automatic rescans off:** never, an install included. The agent reports the networks it is
  attached to and has routes for, which takes no packets, until the operator turns rescans on.
  (Rescan in the dashboard scans what is known; it does not make the agent probe.)
* **Never probed:** now.
* **Probed before, successfully or not:** once the last attempt is older than the interval. A probe
  that keeps failing must not turn into a stream of connects.

An interval of 0 (``ARES_REACH_REFRESH_SECONDS=0``) means no re-detection at all, so it only ever
answers "now" for an agent that has never probed.

One decision is made before this is first asked, by agent.main's reachability loop at start: with
rescans on, a fresh start probes at once, even if an earlier attempt failed. A restart is the
operator's own retry, so it does not wait out the interval the last rule above imposes.
"""

from __future__ import annotations


def probe_delay(
    *,
    auto_rescan: bool,
    probed_at: float | None,
    now: float,
    interval: int,
) -> float | None:
    """Seconds until the next reachability probe: 0 means now, None means none is owed.

    None is "not while nothing changes", not "never": the caller asks again on its next tick, so
    turning rescans back on in the dashboard is picked up without a restart.
    """
    if not auto_rescan:
        return None
    if probed_at is None:
        return 0.0
    if interval <= 0:
        return None
    return max(0.0, probed_at + interval - now)
