"""Carrier completion wait — ``wifit3_wpsplinter._await_completion``.

A write's final fragment is confirmed by silence on this build: the daemon
zeroes the totals before wps_processMsg(), and the garbage message produces no
send. The three other outcomes have to stay distinguishable:

  silence   success
  FACK @id  the fragment was dropped; resend at the same id
  Failure   completed, but the daemon ended the session
  request   completed (a new WSC_START/WSC_MSG arrived)
"""
from __future__ import annotations

import asyncio

import pytest

M = pytest.importorskip("wifit3.dot11.wsc.messages")
W = pytest.importorskip("wifit3_wpsplinter")


class FakeEap:
    def __init__(self, eap_id: int, code: int, opcode: int = 0):
        self.eap_id = eap_id
        self.eap_code = code
        self.wsc_opcode = opcode
        self.raw_wsc_attrs = b""


class FakeEvent:
    def __init__(self, eap=None, leave_frame: int = 0):
        self.eap = eap
        self.leave_frame = leave_frame


def run_completion(events, eap_id: int = 5, wait: float = 0.05):
    queue = list(events)

    async def fake_next_event(_transport, _timeout):
        await asyncio.sleep(0)
        return queue.pop(0) if queue else None

    original = W.next_event
    W.next_event = fake_next_event
    try:
        return asyncio.run(W._await_completion(None, eap_id, wait))
    finally:
        W.next_event = original


def test_silence_is_success():
    ev, dropped = run_completion([])
    assert ev is None
    assert dropped is False


def test_fack_at_the_sent_id_means_the_fragment_was_dropped():
    ev, dropped = run_completion(
        [FakeEvent(FakeEap(5, M.EAP_REQUEST, M.WSC_FRAG_ACK))])
    assert ev is None
    assert dropped is True


def test_failure_at_the_sent_id_completes_the_chain():
    ev, dropped = run_completion([FakeEvent(FakeEap(5, M.EAP_FAILURE))])
    assert ev is not None
    assert ev.eap.eap_code == M.EAP_FAILURE
    assert dropped is False


def test_request_at_the_sent_id_completes_the_chain():
    ev, dropped = run_completion(
        [FakeEvent(FakeEap(5, M.EAP_REQUEST, M.WSC_START))])
    assert ev is not None
    assert ev.eap.wsc_opcode == M.WSC_START
    assert dropped is False
