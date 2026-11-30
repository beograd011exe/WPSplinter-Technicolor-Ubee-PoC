"""Verdict logic for the crash and hunt probes.

The probes used to call silence a crash. These tests pin the replacement: a
positive control first, a recovery poll after, and a gap threshold before
anything is called a crash.
"""
from __future__ import annotations

import asyncio

import pytest

import probe_health as H


# ---------------------------------------------------------------------------
# classifier
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("gap,expected", [
    (0.0, H.MISSED),
    (0.5, H.MISSED),
    (1.99, H.MISSED),
    (2.0, H.RECOVERED),
    (7.5, H.RECOVERED),
    (75.0, H.RECOVERED),
    (None, H.UNRESPONSIVE),
])
def test_classify(gap, expected):
    assert H.classify(gap) == expected


def test_classify_honours_a_custom_grace():
    assert H.classify(4.0, grace=10.0) == H.MISSED
    assert H.classify(4.0, grace=1.0) == H.RECOVERED


def test_only_recovered_counts_as_a_crash():
    crashes = [g for g in (0.0, 1.0, 2.0, 10.0, None) if H.classify(g) == H.RECOVERED]
    assert crashes == [2.0, 10.0]


# ---------------------------------------------------------------------------
# health check
# ---------------------------------------------------------------------------

class Fakes:
    def __init__(self, assoc=True, sessions=(1,), facks=(object(),)):
        self.assoc = assoc
        self.sessions = list(sessions)
        self.facks = list(facks)
        self.sent = []
        self.assoc_calls = 0

    async def associate(self):
        self.assoc_calls += 1
        return self.assoc

    async def open_session(self):
        return self.sessions.pop(0) if self.sessions else None

    async def send(self, frame):
        self.sent.append(frame)

    async def await_fack(self, _wait):
        return self.facks.pop(0) if self.facks else None


def health(f: Fakes) -> H.WpsHealth:
    return H.WpsHealth(f.associate, f.open_session, f.send, f.await_fack,
                       wait=0.01, build_cap=lambda sid: b"\x00" * 12)


def test_health_passes_on_a_fack():
    f = Fakes()
    result = asyncio.run(health(f).check())
    assert result
    assert len(f.sent) == 1
    assert result.elapsed >= 0.0


def test_health_fails_without_association():
    f = Fakes(assoc=False)
    result = asyncio.run(health(f).check())
    assert not result
    assert "assoc" in result.detail
    assert f.sent == []


def test_health_fails_without_a_wps_session():
    f = Fakes(sessions=())
    result = asyncio.run(health(f).check())
    assert not result
    assert "WSC_START" in result.detail
    assert f.sent == []


def test_health_fails_without_a_fack():
    f = Fakes(facks=())
    result = asyncio.run(health(f).check())
    assert not result
    assert "FRAG_ACK" in result.detail


# ---------------------------------------------------------------------------
# recovery poll
# ---------------------------------------------------------------------------

def test_recovery_returns_none_when_the_daemon_never_answers():
    f = Fakes(facks=())
    gap = asyncio.run(health(f).wait_for_recovery(window=0.05, poll=0.01))
    assert gap is None


def test_recovery_reports_a_gap_once_the_daemon_answers():
    # first check: assoc ok, session ok, no FACK; second check: FACK
    f = Fakes(sessions=(1, 1), facks=(None, object()))
    gap = asyncio.run(health(f).wait_for_recovery(window=1.0, poll=0.01))
    assert gap is not None
    assert gap >= 0


def test_recovery_subtracts_the_healthy_handshake_baseline():
    f = Fakes(sessions=(1, 1), facks=(None, object()))
    gap = asyncio.run(health(f).wait_for_recovery(
        window=1.0, poll=0.01, baseline=10.0))
    assert gap == 0.0


# ---------------------------------------------------------------------------
# combined flow
# ---------------------------------------------------------------------------

def test_unhealthy_control_aborts_before_the_experiment():
    f = Fakes(facks=())
    ran = []

    async def experiment():
        ran.append(True)

    verdict, gap, detail = asyncio.run(
        H.run_with_recovery(health(f), experiment, window=0.05, poll=0.01))
    assert verdict == H.NOT_HEALTHY
    assert ran == []
    assert gap is None


def test_experiment_runs_after_a_healthy_control():
    # control consumes one FACK; recovery consumes the next
    f = Fakes(sessions=(1, 1), facks=(object(), object()))
    ran = []

    async def experiment():
        ran.append(True)
        return "sent"

    verdict, gap, obs = asyncio.run(
        H.run_with_recovery(health(f), experiment, grace=2.0, window=1.0, poll=0.01))
    assert ran == [True]
    assert obs == "sent"
    assert verdict in (H.MISSED, H.RECOVERED)
