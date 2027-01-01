"""Reader state model — ``probe_dump.Reader``.

Every live failure on the EVW32C so far was an id or a byte-offset mistake, not
a bad address, so these tests pin the two rules that were measured on the wire
with ``probe_ids.py`` and derived from ``ap_eap_sm.c``:

  id rule      the daemon's counter advances once per accepted frame; a FACK is
               stamped one past the id we sent; a non-MF fragment burns an id
               without answering. Modelled as a single ``tx_id``.

  copy rule    process_frag copies from ``eap_msg + sizeof(WpsEapHdr) +
               LF_bytes``, so for the first fragment payload[i] lands at
               frags_received[i + 14]. An earlier note had this backwards as
               i + 12; the tests below pin 14.

They need the wifit3 checkout on ``sys.path``; ``conftest.py`` skips the file
when it is not.
"""
from __future__ import annotations

import asyncio

import pytest

M = pytest.importorskip("wifit3.dot11.wsc.messages")
probe_dump = pytest.importorskip("probe_dump")


class FakeEap:
    def __init__(self, eap_id: int, code: int, opcode: int = 0, attrs: bytes = b""):
        self.eap_id = eap_id
        self.eap_code = code
        self.wsc_opcode = opcode
        self.raw_wsc_attrs = attrs


class FakeEvent:
    def __init__(self, eap=None, leave_frame: int = 0):
        self.eap = eap
        self.leave_frame = leave_frame


class FakeTransport:
    def __init__(self):
        self.drains = 0

    def drain(self) -> None:
        self.drains += 1


def make_reader(events, session_id=1, wait=0.05):
    """Reader wired to a scripted event queue instead of a radio."""
    t = FakeTransport()
    sent: list[bytes] = []

    async def send(frame: bytes) -> None:
        sent.append(frame)

    reader = probe_dump.Reader(t, send, wait, print, session_id=session_id)

    queue = list(events)

    async def next_event(_timeout):
        await asyncio.sleep(0)
        return queue.pop(0) if queue else None

    reader.next_event = next_event
    reader.sent = sent
    reader.transport = t
    return reader


def fack_event(eap_id: int) -> FakeEvent:
    return FakeEvent(FakeEap(eap_id, M.EAP_REQUEST, M.WSC_FRAG_ACK))


def failure_event(eap_id: int) -> FakeEvent:
    return FakeEvent(FakeEap(eap_id, M.EAP_FAILURE))


def start_event(eap_id: int) -> FakeEvent:
    return FakeEvent(FakeEap(eap_id, M.EAP_REQUEST, M.WSC_START))


def leak_event(eap_id: int, data: bytes) -> FakeEvent:
    return FakeEvent(FakeEap(eap_id, M.EAP_REQUEST, M.WSC_MSG, data))


def sent_ids(reader) -> list[int]:
    """EAP id byte of every frame the reader transmitted."""
    return [frame[5] for frame in reader.sent]


# ---------------------------------------------------------------------------
# tx counter
# ---------------------------------------------------------------------------

def test_session_start_seeds_the_tx_counter():
    reader = make_reader([], session_id=1)
    assert reader.tx_id == 1
    assert reader.session_dead is False
    assert reader.session_spent is False


def test_bump_returns_the_sent_id_and_advances():
    reader = make_reader([], session_id=7)
    assert reader.bump() == 7
    assert reader.tx_id == 8
    assert reader.bump() == 8


def test_tx_counter_wraps_at_256():
    reader = make_reader([], session_id=255)
    assert reader.bump() == 255
    assert reader.tx_id == 0


# ---------------------------------------------------------------------------
# fack()
# ---------------------------------------------------------------------------

def test_fack_accepts_the_exact_expected_id():
    reader = make_reader([fack_event(2)], session_id=1)
    reader.bump()
    ev = asyncio.run(reader.fack())
    assert ev is not None
    assert reader.tx_id == 2


def test_fack_rejects_a_stale_id():
    """A retransmitted FACK must not be consumed as if it were the reply."""
    reader = make_reader([fack_event(1)], session_id=1)
    reader.bump()
    assert asyncio.run(reader.fack()) is None


def test_fack_rejects_a_frame_carrying_attributes():
    reader = make_reader([FakeEvent(FakeEap(2, M.EAP_REQUEST, M.WSC_FRAG_ACK, b"\x01"))],
                         session_id=1)
    reader.bump()
    assert asyncio.run(reader.fack()) is None


def test_fack_rejects_an_eap_failure():
    reader = make_reader([failure_event(2)], session_id=1)
    reader.bump()
    assert asyncio.run(reader.fack()) is None
    assert reader.session_dead is True


def test_fack_marks_the_session_dead_on_a_deauth():
    reader = make_reader([FakeEvent(leave_frame=0xC0)], session_id=1)
    reader.bump()
    assert asyncio.run(reader.fack()) is None
    assert reader.session_dead is True


def test_a_stale_failure_is_ignored():
    reader = make_reader([failure_event(9)], session_id=1)
    reader.bump()
    assert asyncio.run(reader.fack()) is None
    assert reader.session_dead is False


def test_fack_ids_wrap_at_256():
    reader = make_reader([fack_event(0)], session_id=255)
    reader.bump()
    assert asyncio.run(reader.fack()) is not None
    assert reader.tx_id == 0


# ---------------------------------------------------------------------------
# counter adoption (auto resync)
# ---------------------------------------------------------------------------

def test_first_unexpected_fack_adopts_the_daemon_counter():
    """A retransmitted WSC_START leaves our seed behind the daemon's counter.

    The frame is already on the air and the FACK carries the counter, so the
    reader takes it once rather than failing a healthy session.
    """
    reader = make_reader([fack_event(5)], session_id=1)
    reader.bump()                       # sent at 1, expecting 2
    ev = asyncio.run(reader.fack())
    assert ev is not None
    assert reader.tx_id == 5
    assert reader.last_id == 5
    assert reader.resynced is True


def test_adoption_happens_once_per_session():
    reader = make_reader([fack_event(5), fack_event(9)], session_id=1)
    reader.bump()
    assert asyncio.run(reader.fack()) is not None       # adopts 5
    reader.tx_id = 2                                    # next send
    assert asyncio.run(reader.fack()) is None           # 9 is not adopted
    assert reader.tx_id == 2


def test_a_fack_at_the_sent_id_is_a_retransmission_not_a_resync():
    """want-1 is the frame we just sent: sta_retrans:527 ignores it."""
    reader = make_reader([fack_event(1)], session_id=1)
    reader.bump()                       # sent at 1, expecting 2
    assert asyncio.run(reader.fack()) is None
    assert reader.resynced is False
    assert reader.tx_id == 2


def test_auto_resync_can_be_disabled():
    reader = make_reader([fack_event(5)], session_id=1)
    reader.auto_resync = False
    reader.bump()
    assert asyncio.run(reader.fack()) is None
    assert reader.tx_id == 2
    assert reader.resynced is False


def test_a_repeated_unexpected_id_marks_the_daemon_parked():
    reader = make_reader([fack_event(5), fack_event(5)], session_id=1)
    reader.auto_resync = False
    reader.bump()
    assert asyncio.run(reader.fack()) is None
    assert asyncio.run(reader.fack()) is None
    assert reader.parked is True


def test_a_new_session_allows_another_adoption():
    reader = make_reader([], session_id=1)
    reader.resynced = True
    reader.session_started(7)
    assert reader.resynced is False


def test_a_shifted_counter_still_completes_a_read():
    """The point of adoption: one stale WSC_START must not cost a read."""
    reader = make_reader(
        [fack_event(7),                       # sent at 1, counter is 7 -> adopt
         fack_event(8),                       # sent at 7, answered at 8
         fack_event(9),
         leak_event(10, b"\xbb" * 8)],
        session_id=1)
    assert asyncio.run(reader.read(0x81F0CFAC, 8)) == b"\xbb" * 8
    assert reader.resynced is True


# ---------------------------------------------------------------------------
# trigger_sweep()
# ---------------------------------------------------------------------------

def test_trigger_sweep_fires_three_id_ranges_and_reassociates():
    frames: list[bytes] = []
    reassociated: list[bool] = []

    async def send(frame: bytes) -> None:
        frames.append(frame)

    async def reassoc() -> None:
        reassociated.append(True)

    sent = asyncio.run(probe_dump.trigger_sweep(
        send, 10, wait=0.05, reassoc=reassoc))

    assert sent == 13
    assert [f[5] for f in frames] == (
        [11, 12, 13, 14, 15] + [20, 21, 22, 23, 24] + [30, 31, 32])
    assert reassociated == [True]
    # The last three are EAP-Response/Identity, not WSC.
    assert [f[8] for f in frames[-3:]] == [M.EAP_TYPE_IDENTITY] * 3


def test_trigger_sweep_survives_a_failed_reassociation():
    frames: list[bytes] = []

    async def send(frame: bytes) -> None:
        frames.append(frame)

    async def boom() -> None:
        raise RuntimeError("assoc refused")

    sent = asyncio.run(probe_dump.trigger_sweep(
        send, 0, wait=0.05, reassoc=boom))
    assert sent == 13
    assert len(frames) == 13


# ---------------------------------------------------------------------------
# completion()
# ---------------------------------------------------------------------------

def test_failure_completion_returns_the_failure():
    reader = make_reader([failure_event(3)])
    done, dropped = asyncio.run(reader.completion(3))
    assert done is not None
    assert done.eap.eap_code == M.EAP_FAILURE
    assert dropped is False


def test_request_completion_returns_the_request():
    reader = make_reader([start_event(3)])
    done, _ = asyncio.run(reader.completion(3))
    assert done is not None
    assert done.eap.wsc_opcode == M.WSC_START


def test_trailing_failure_supersedes_an_earlier_request():
    reader = make_reader([start_event(3), failure_event(3)])
    done, _ = asyncio.run(reader.completion(3))
    assert done is not None
    assert done.eap.eap_code == M.EAP_FAILURE


def test_missing_completion_returns_none():
    reader = make_reader([])
    done, dropped = asyncio.run(reader.completion(3))
    assert done is None
    assert dropped is False


def test_completion_does_not_misread_a_leak_as_a_dropped_final():
    """The leak frame reuses opcode 0x06 but carries attributes; only a bare
    FACK at the sent id means the final was dropped."""
    reader = make_reader(
        [FakeEvent(FakeEap(3, M.EAP_REQUEST, M.WSC_FRAG_ACK, b"\x00" * 4))])
    done, dropped = asyncio.run(reader.completion(3))
    assert done is None
    assert dropped is False


def test_completion_accepts_a_failure_one_id_past_the_final():
    """The daemon increments eap_id before dispatching the completed message,
    so its reaction carries the incremented id."""
    reader = make_reader([failure_event(4)])
    done, dropped = asyncio.run(reader.completion(3))
    assert done is not None
    assert done.eap.eap_code == M.EAP_FAILURE
    assert dropped is False


def test_unrelated_ids_are_not_consumed():
    reader = make_reader([fack_event(9)])
    done, dropped = asyncio.run(reader.completion(3))
    assert done is None
    assert dropped is False


def test_retransmitted_fack_marks_the_fragment_dropped():
    """The daemon repeats the FACK we were answering when our frame never
    arrived; that is the only signal that the final fragment was lost."""
    reader = make_reader([fack_event(3), fack_event(3)])
    done, dropped = asyncio.run(reader.completion(3))
    assert done is None
    assert dropped is True


# ---------------------------------------------------------------------------
# reset()
# ---------------------------------------------------------------------------

def test_reset_sends_two_frames_and_accepts_silence():
    """Silence after the final fragment is the normal case: the totals are
    zeroed before wps_processMsg runs, and a garbage message returns WPS_CONT."""
    reader = make_reader([fack_event(2)], session_id=1)
    assert asyncio.run(reader.reset()) == "clean"
    assert sent_ids(reader) == [1, 2]
    assert reader.tx_id == 3
    assert reader.session_dead is False
    # No read preceded this reset, so it is assumed fresh (frags_received[0])
    # and the session is not spent.
    assert reader.session_spent is False


def test_reset_from_a_clean_state_does_not_spend_the_session():
    reader = make_reader([fack_event(2)], session_id=1)
    reader.clean = True
    assert asyncio.run(reader.reset()) == "clean"
    assert reader.session_spent is False


def test_reset_reports_dead_when_the_daemon_ends_the_session():
    reader = make_reader([fack_event(2), failure_event(2)], session_id=1)
    assert asyncio.run(reader.reset()) == "dead"
    assert reader.session_dead is True


def test_reset_without_a_fack_falls_back_to_the_final():
    """The target does not FACK the first reset fragment after a read; the
    final's silent completion is taken as a clean (blind) reset."""
    reader = make_reader([], session_id=1)
    assert asyncio.run(reader.reset()) == "clean-blind"
    assert sent_ids(reader) == [1, 2]
    assert reader.clean is True
    assert reader.session_dead is False


def test_a_deauth_during_completion_is_not_clean():
    """A deauth hides whether the totals were zeroed; do not claim clean."""
    reader = make_reader([fack_event(2), FakeEvent(leave_frame=0xC0)], session_id=1)
    assert asyncio.run(reader.reset()) == "failed"
    assert reader.session_dead is True
    assert reader.clean is False
    assert reader.dirty_known is True


def test_reset_resends_the_final_fragment_before_stepping_the_id():
    """A dropped final is resent at the same id; after a second drop the id
    steps forward, because a final that landed on eap_id-1 is ignored forever
    by sta_retrans() and resending at that id can never succeed."""
    reader = make_reader([fack_event(2), fack_event(2), fack_event(2)], session_id=1)
    assert asyncio.run(reader.reset()) == "clean"
    assert sent_ids(reader) == [1, 2, 2, 3]
    assert reader.tx_id == 4


# ---------------------------------------------------------------------------
# ensure_clean(): the only sanctioned way to get ready for a read
# ---------------------------------------------------------------------------

class Resession:
    """Records calls and reseeds the reader, like a real re-association would."""

    def __init__(self, reader, ok=True, new_id=9):
        self.reader = reader
        self.ok = ok
        self.new_id = new_id
        self.calls = 0

    async def __call__(self) -> bool:
        self.calls += 1
        if not self.ok:
            return False
        self.reader.session_started(self.new_id)
        return True


def test_ensure_clean_is_free_when_the_totals_are_already_zero():
    reader = make_reader([])
    reader.clean = True
    resession = Resession(reader)
    assert asyncio.run(reader.ensure_clean(resession)) is True
    assert resession.calls == 0
    assert sent_ids(reader) == []


def stub_totals(reader, value):
    """Replace the totals probe. completion() drains unrelated events while it
    waits, so a scripted queue cannot hold a probe answer behind a reset; the
    flow tests stub it and the probe gets its own tests below."""
    async def _probe(timeout=None):
        return value
    reader.totals_clean = _probe


def test_ensure_clean_reseeds_after_a_dirty_reset():
    """A reset that follows a read zeroes the totals but poisons the session
    it ran in, so the reader must reseed before the next read -- and the
    reseed is enough, because the reset already proved the totals zero.

    Since the totals probe was added, "proved" means the daemon answered the
    MF-without-LF fragment with EAP_Failure, not merely that it went quiet."""
    reader = make_reader([fack_event(2)], session_id=1)
    stub_totals(reader, True)
    reader.invalidate()          # a read just moved total_received
    resession = Resession(reader)
    assert asyncio.run(reader.ensure_clean(resession)) is True
    assert resession.calls == 1
    assert reader.clean is True
    assert reader.session_dead is False
    assert reader.session_spent is False
    # frag1, final; the probe is stubbed
    assert sent_ids(reader) == [1, 2]


def test_ensure_clean_reassociates_a_dead_session_before_reading():
    """One reseed opens a session to reset on; with no read behind it, that
    reset is fresh and the read can follow directly."""
    reader = make_reader([fack_event(10)], session_id=1)
    stub_totals(reader, True)
    reader.session_dead = True
    resession = Resession(reader, new_id=9)
    assert asyncio.run(reader.ensure_clean(resession)) is True
    assert resession.calls == 1
    assert reader.session_dead is False
    assert reader.clean is True
    assert sent_ids(reader) == [9, 10]


def test_ensure_clean_keeps_the_totals_clean_across_a_dead_reset():
    """reset() -> "dead" already zeroed the totals, so the caller must not pay
    for a second reset after re-associating."""
    reader = make_reader([fack_event(2), failure_event(2)], session_id=1)
    resession = Resession(reader, new_id=9)
    assert asyncio.run(reader.ensure_clean(resession)) is True
    assert resession.calls == 1
    assert reader.clean is True
    assert sent_ids(reader) == [1, 2]


def test_ensure_clean_rejects_a_blind_reset_nobody_confirmed():
    """Silence after the final fragment is not proof the totals are zero. With
    no confirming answer from the totals probe, the reader must refuse to read
    rather than send frag2 into a dirty reassembly and burn the slot."""
    reader = make_reader([], session_id=1)
    stub_totals(reader, None)
    resession = Resession(reader)
    assert asyncio.run(reader.ensure_clean(resession)) is False
    assert reader.clean is False


def test_ensure_clean_accepts_a_blind_reset_the_probe_confirms():
    """Same blind reset, but the MF-without-LF probe draws EAP_Failure, which
    means total_bytes_to_recv is zero. That is a positive confirmation."""
    reader = make_reader([], session_id=1)
    stub_totals(reader, True)
    resession = Resession(reader)
    assert asyncio.run(reader.ensure_clean(resession)) is True
    assert reader.clean is True
    assert sent_ids(reader) == [1, 2]


def test_totals_probe_reads_eap_failure_as_clean():
    """total_bytes_to_recv == 0 is the only state in which the daemon rejects
    an MF-without-LF fragment, so EAP_Failure is a positive clean signal."""
    reader = make_reader([failure_event(2)], session_id=1)
    assert asyncio.run(reader.totals_clean()) is True


def test_totals_probe_reads_a_fack_as_dirty():
    """A FACK to the MF-without-LF fragment means total_bytes_to_recv is stale."""
    reader = make_reader([fack_event(2)], session_id=1)
    assert asyncio.run(reader.totals_clean()) is False


def test_totals_probe_is_inconclusive_on_silence():
    reader = make_reader([], session_id=1)
    assert asyncio.run(reader.totals_clean()) is None


# ---------------------------------------------------------------------------
# leak(): a truncated payload is still target memory
# ---------------------------------------------------------------------------

def test_leak_rejects_a_short_payload_by_default():
    reader = make_reader([leak_event(2, b"\xaa" * 4)], session_id=1)
    assert asyncio.run(reader.leak(2, 8)) is None


def test_leak_accepts_a_short_payload_when_asked():
    """sendNextFrag writes a 32-byte header at target-32, so a read near a
    boundary comes back truncated. Those bytes are real; do not discard them."""
    reader = make_reader([leak_event(2, b"\xaa" * 4)], session_id=1)
    ev = asyncio.run(reader.leak(2, 8, accept_short=True))
    assert ev is not None and ev.eap.raw_wsc_attrs == b"\xaa" * 4


def test_leak_never_accepts_an_empty_payload():
    """A bare FACK has no attributes; it is not a short leak."""
    reader = make_reader([fack_event(2)], session_id=1)
    assert asyncio.run(reader.leak(2, 8, accept_short=True)) is None


# ---------------------------------------------------------------------------
# parked-daemon detection: the same FACK id answering two different sends
# ---------------------------------------------------------------------------

def test_two_stray_facks_at_the_same_id_mark_the_daemon_parked():
    """A daemon that answers id 2 to sends at 3 and 4 is in its own send loop,
    not parsing our frames. No id choice can help, so stop."""
    reader = make_reader([fack_event(2), fack_event(2)], session_id=1)
    reader.tx_id = 3                      # we send at 3, it answers 2
    assert asyncio.run(reader.fack(timeout=0.2)) is None
    assert reader.parked is True


def test_a_single_stray_fack_is_not_called_parked():
    """One mismatch is a lost or crossed frame, not a wedge."""
    reader = make_reader([fack_event(2)], session_id=1)
    reader.tx_id = 3
    asyncio.run(reader.fack(timeout=0.1))
    assert reader.parked is False


def test_reset_bails_out_of_the_ladder_once_the_daemon_is_parked():
    """The ladder must not spend four frames on a daemon that ignores ids."""
    reader = make_reader([fack_event(2)] * 8, session_id=1)
    assert asyncio.run(reader.reset()) == "failed"
    assert reader.parked is True
    # frag1 + at most the same-id retries, then the stray-id probes stop it
    assert len(reader.sent) <= 4


def test_ensure_clean_gives_up_when_reassociation_fails():
    reader = make_reader([], session_id=1)
    reader.session_dead = True
    resession = Resession(reader, ok=False)
    assert asyncio.run(reader.ensure_clean(resession)) is False
    assert resession.calls == 1


# ---------------------------------------------------------------------------
# read(): ids and geometry
# ---------------------------------------------------------------------------

def test_read_uses_four_consecutive_ids():
    reader = make_reader([fack_event(2), fack_event(3), fack_event(4), fack_event(5),
                          leak_event(5, b"\xaa" * 8)], session_id=1)
    data = asyncio.run(reader.read(0x81F0CFAC, 8))
    assert data == b"\xaa" * 8
    # two data fragments and the stage-2 copy at 1,2,3; the bare FRAG_ACK at 4
    assert sent_ids(reader) == [1, 2, 3, 4]
    # the leak is stamped one past the FRAG_ACK
    assert reader.tx_id == 5


def test_read_returns_none_when_a_fack_is_missing():
    reader = make_reader([fack_event(2)], session_id=1)
    assert asyncio.run(reader.read(0x81F0CFAC, 8)) is None


def test_read_rejects_a_leak_of_the_wrong_length():
    reader = make_reader([fack_event(2), fack_event(3), fack_event(4), fack_event(5),
                          leak_event(6, b"\xaa" * 9)], session_id=1)
    assert asyncio.run(reader.read(0x81F0CFAC, 8)) is None


def _reassemble(payload: bytes, first: int):
    """Replay process_frag over one read's two data fragments.

    frag1: copy the 14-byte WpsEapHdr, then the whole chunk at offset 14
           (wps_len counts the 2-byte length field, which the copy skips).
    frag2: copy its chunk at the running total_received.
    """
    frags = bytearray(0x1000)
    frags[0:14] = b"\x00" * 14
    total = 14
    frags[total:total + first] = payload[:first]
    total += first
    rest = payload[first:]
    frags[total:total + len(rest)] = rest
    total += len(rest)
    return frags, total


def test_read_payload_lands_total_received_on_0x808():
    """The whole primitive depends on this: after stage 1 the next copy must
    start exactly on next_frag_to_send."""
    total_len = probe_dump.TR_SET - probe_dump.PAYLOAD_SKEW
    first = min(probe_dump.FRAG_MAX, total_len)
    rest = total_len - first
    value = probe_dump.TR_SET - rest
    payload = bytearray(b"\x41" * total_len)
    lo = 0x804 - probe_dump.PAYLOAD_SKEW
    payload[lo:lo + 4] = probe_dump._u32(value)

    frags, total = _reassemble(bytes(payload), first)
    assert total == 0x808, f"total_received ended at 0x{total:x}"
    assert int.from_bytes(frags[0x804:0x808], "big") == value
    # and nothing spilled onto next_frag_to_send
    assert frags[0x808:0x80C] == b"\x00" * 4


def test_read_with_a_completion_prefix_wraps_the_tail_in_a_vendor_extension():
    prefix = b"\x10\x4a\x00\x01\x10\x10\x22\x00\x01\x04"
    reader = make_reader([fack_event(2), fack_event(3), fack_event(4), fack_event(5),
                          leak_event(5, b"\xaa" * 8)], session_id=1)
    reader.completion_prefix = prefix
    assert asyncio.run(reader.read(0x81F0CFAC, 8)) == b"\xaa" * 8
    payload = reader.sent[0][20:]      # EAPOL(4) + EAP header(4) + expanded(12)
    assert payload.startswith(prefix)
    ext = int.from_bytes(payload[len(prefix):len(prefix) + 4], "big")
    assert ext == 0xFFFF0000 | (probe_dump.COMPLETION_LEN - len(prefix) - 4)


def test_read_resyncs_to_the_fack_id_when_the_session_is_stale():
    reader = make_reader([fack_event(9), fack_event(10), fack_event(11),
                          leak_event(12, b"\xbb" * 8)], session_id=1)
    reader.resync = True
    assert asyncio.run(reader.read(0x81F0CFAC, 8)) == b"\xbb" * 8
    assert sent_ids(reader) == [1, 9, 10, 11]


def test_compact_read_writes_the_tail_fields_and_leaves_0x800():
    reader = make_reader([fack_event(2), fack_event(3),
                          leak_event(4, b"\xcc" * 8)], session_id=1)
    reader.clean = True
    assert asyncio.run(reader.read_compact(0x81F0CFAC, 8)) == b"\xcc" * 8
    assert sent_ids(reader) == [1, 2, 3]
    second = reader.sent[1][18:]      # frag2 has no LF field: header is 18 bytes
    assert second[640:644] == probe_dump._u32(0x800 - probe_dump.COMPACT_REST)
    assert second[644:648] == probe_dump._u32(0x81F0CFAC - probe_dump.FRAG_MAX)
    assert second[648:652] == probe_dump._u32(probe_dump.FRAG_MAX + 8)


def test_compact_read_wraps_the_tail_for_the_2034_byte_completion():
    prefix = b"\x10\x4a\x00\x01\x10\x10\x22\x00\x01\x04"
    reader = make_reader([fack_event(2), fack_event(3),
                          leak_event(4, b"\xcc" * 8)], session_id=1)
    reader.clean = True
    reader.completion_prefix = prefix
    assert asyncio.run(reader.read_compact(0x81F0CFAC, 8)) == b"\xcc" * 8
    payload = reader.sent[0][20:]
    assert payload.startswith(prefix)
    ext = int.from_bytes(payload[len(prefix):len(prefix) + 4], "big")
    assert ext == 0xFFFF0000 | (probe_dump.COMPACT_COMPLETION_LEN - len(prefix) - 4)


def test_compact_read_refuses_a_dirty_reassembly():
    reader = make_reader([], session_id=1)
    with pytest.raises(RuntimeError):
        asyncio.run(reader.read_compact(0x81F0CFAC, 8))


def test_reset_empty_completes_the_compact_read():
    """Silence is the designed success: the M1-shaped completion returns
    WPS_CONT with no send.  No totals probe is sent -- on the live r5714
    daemon the probe's EAP-Failure ends the session and kills the chain."""
    reader = make_reader([], session_id=1)
    stub_totals(reader, None)
    assert asyncio.run(reader.reset_empty()) == "clean"
    assert sent_ids(reader) == [1]
    assert reader.clean is True
    assert reader.session_dead is False


def test_reset_empty_does_not_probe_the_totals():
    """The probe frame would draw an EAP-Failure and end the session, so a
    chained read must never send it after the empty final."""
    reader = make_reader([], session_id=1)
    called = []

    async def _probe(*_a, **_k):
        called.append(True)
        return True

    reader.totals_clean = _probe
    assert asyncio.run(reader.reset_empty()) == "clean"
    assert called == []


def test_reset_empty_still_refuses_a_dropped_final():
    """A retransmitted FACK at the sent id means the final never landed:
    the totals were not zeroed, so the chain must stop."""
    reader = make_reader([fack_event(1)], session_id=1)
    assert asyncio.run(reader.reset_empty()) == "failed"
    assert reader.clean is False


def test_read_writes_frag_size_as_advance_plus_length():
    """sendNextFrag subtracts eap_frag_threshold *before* it picks the send
    length, so frag_size must be 1398+length for `length` bytes to come back
    and for the leftover frag_size to fall through the FRAGMENTING guard."""
    reader = make_reader([fack_event(2), fack_event(3), fack_event(4), fack_event(5),
                          leak_event(5, b"\xaa" * 16)], session_id=1)
    data = asyncio.run(reader.read(0x81F0CFAC, 16))
    assert data == b"\xaa" * 16
    stage2 = reader.sent[2]
    assert stage2[-8:] == probe_dump._u32(0x81F0CFAC - probe_dump.FRAG_MAX) \
        + probe_dump._u32(probe_dump.FRAG_MAX + 16)


@pytest.mark.parametrize("length", [0, -1, probe_dump.FRAG_MAX, 4096])
def test_read_rejects_out_of_range_lengths(length):
    reader = make_reader([])
    with pytest.raises(ValueError):
        asyncio.run(reader.read(0x81F0D000, length))


def test_read_rejects_addresses_below_one_fragment():
    reader = make_reader([])
    with pytest.raises(ValueError):
        asyncio.run(reader.read(probe_dump.FRAG_MAX - 1, 16))


def test_read_rejects_addresses_that_wrap_32_bits():
    reader = make_reader([])
    with pytest.raises(ValueError):
        asyncio.run(reader.read(0xFFFFFFF0, 64))


def test_read_refuses_a_session_the_daemon_already_ended():
    """A completed reassembly ends the session; the fragments of a read would
    go unanswered, so the mistake has to surface instead of looking like a
    dropped frame."""
    reader = make_reader([])
    reader.session_dead = True
    with pytest.raises(RuntimeError):
        asyncio.run(reader.read(0x81F0CFAC, 8))
    assert sent_ids(reader) == []


def test_read_invalidates_the_clean_flag():
    reader = make_reader([fack_event(2), fack_event(3), fack_event(4), fack_event(5),
                          leak_event(5, b"\xaa" * 8)], session_id=1)
    reader.clean = True
    assert asyncio.run(reader.read(0x81F0CFAC, 8)) == b"\xaa" * 8
    assert reader.clean is False
    assert reader.dirty_known is True


def test_a_failed_read_still_invalidates_the_clean_flag():
    reader = make_reader([fack_event(2)], session_id=1)
    reader.clean = True
    assert asyncio.run(reader.read(0x81F0CFAC, 8)) is None
    assert reader.clean is False
    assert reader.dirty_known is True


def test_a_new_session_keeps_the_known_dirty_state():
    """Totals survive cleanUpSta, so reseeding must not forget that a read
    left the reassembly armed."""
    reader = make_reader([], session_id=1)
    reader.invalidate()
    reader.session_started(9)
    assert reader.dirty_known is True
    assert reader.clean is False
