"""Liveness classification for the crash and hunt probes.

Silence is not evidence. On this target a missing FRAG_ACK can mean the daemon
died, the frame was lost, the STA slot moved, the adapter dropped a packet, or
the AP rebooted for an unrelated reason. ``probe_crash`` and ``probe_hunt``
both used to report the first of those for any of them.

This module supplies the missing half of the experiment:

* a **positive control** — a cap frame that must produce a FRAG_ACK before the
  interesting frame is sent, proving the path works in this session;
* a **recovery poll** — after the interesting frame, keep asking until the
  daemon answers again, and record how long the gap was;
* a **classifier** — turn (silence seen, gap) into one of four verdicts, only
  one of which is a crash.

The classifier is pure so the probe's conclusions can be tested without a
radio.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

# verdicts
HEALTHY = "healthy"                # positive control answered
NOT_HEALTHY = "not-healthy"        # positive control never answered; abort
MISSED = "missed"                  # answered again immediately; nothing happened
RECOVERED = "recovered"            # gap before it answered again; consistent with a crash
UNRESPONSIVE = "unresponsive"      # never answered inside the window; inconclusive

DEFAULT_GRACE = 2.0
DEFAULT_POLL = 1.0
DEFAULT_WINDOW = 90.0


def classify(gap: Optional[float], grace: float = DEFAULT_GRACE) -> str:
    """Map a recovery gap to a verdict.

    ``gap`` is seconds from the silent frame to the first successful health
    check, or ``None`` if the daemon never came back inside the window.

    A gap shorter than ``grace`` means the daemon was answering all along and
    the "silence" was a lost or late frame — not a crash. This is the case
    that produced false positives in earlier sessions.
    """
    if gap is None:
        return UNRESPONSIVE
    if gap < grace:
        return MISSED
    return RECOVERED


@dataclass
class HealthResult:
    alive: bool
    detail: str = ""
    elapsed: float = 0.0

    def __bool__(self) -> bool:
        return self.alive


class WpsHealth:
    """Health probe built from the primitives a caller already owns.

    Parameters are callables rather than objects so this works with any of the
    probes without importing their transport:

    ``associate``
        ``async () -> bool`` — (re)associate with the AP.
    ``open_session``
        ``async () -> int | None`` — enter WPS and return the WSC_START id.
    ``send``
        ``async (bytes) -> None`` — transmit one EAPOL payload.
    ``await_fack``
        ``async (float) -> object | None`` — wait for the next FRAG_ACK.
    """

    def __init__(self, associate, open_session, send, await_fack, *,
                 wait: float = 4.0, build_cap=None):
        self._associate = associate
        self._open_session = open_session
        self._send = send
        self._await_fack = await_fack
        self._build_cap = build_cap
        self.wait = wait

    def _cap(self, session: int) -> bytes:
        if self._build_cap is not None:
            return self._build_cap(session)
        from wifit3_wpsplinter import _wsc
        # 12 bytes with LF|MF and a declared total of 0x800 is the smallest
        # frame the reassembler will acknowledge without moving the write index.
        return _wsc(session, b"\x00" * 12, declared=0x800, mf=True)

    async def check(self) -> HealthResult:
        """Run the positive control and record how long it took."""
        start = time.monotonic()
        result = await self._check()
        result.elapsed = time.monotonic() - start
        return result

    async def _check(self) -> HealthResult:
        """Positive control: associate, open WPS, send a cap frame, expect FACK."""
        if not await self._associate():
            return HealthResult(False, "assoc failed")
        session = await self._open_session()
        if session is None:
            return HealthResult(False, "no WSC_START")
        await self._send(self._cap(session))
        ev = await self._await_fack(self.wait)
        if ev is None:
            return HealthResult(False, "no FRAG_ACK to the control frame")
        return HealthResult(True, "FRAG_ACK received")

    async def wait_for_recovery(self, *, window: float = DEFAULT_WINDOW,
                                poll: float = DEFAULT_POLL,
                                baseline: Optional[float] = None) -> Optional[float]:
        """Poll the positive control until it answers. Returns the gap, or None.

        The gap includes one full check -- association, WPS entry, cap frame
        and FACK -- so a healthy daemon can otherwise look "gone" for the
        length of its own handshake. ``baseline`` is the duration of a healthy
        check (the pre-flight); subtracting it leaves the downtime.
        """
        start = time.monotonic()
        while time.monotonic() - start <= window:
            if await self.check():
                gap = time.monotonic() - start
                if baseline is not None:
                    gap = max(0.0, gap - baseline)
                return gap
            await asyncio.sleep(poll)
        return None


async def run_with_recovery(health: WpsHealth, send_and_observe: Callable[[], Awaitable[object]],
                            *, grace: float = DEFAULT_GRACE,
                            window: float = DEFAULT_WINDOW,
                            poll: float = DEFAULT_POLL,
                            baseline: Optional[float] = None
                            ) -> tuple[str, Optional[float], object]:
    """Run the positive control, the experiment, then the recovery poll.

    Returns ``(verdict, gap, observation)``. ``observation`` is whatever the
    experiment returned, so the caller can still report its own detail.
    """
    control = await health.check()
    if not control:
        return NOT_HEALTHY, None, control.detail
    observation = await send_and_observe()
    gap = await health.wait_for_recovery(window=window, poll=poll, baseline=baseline)
    return classify(gap, grace), gap, observation
