"""Semantics of the offline ``ap_eap_sm`` model.

These tests are the specification for everything else in this directory: if a
probe's frame sequence does not produce the state asserted here, the probe is
wrong, not the target.
"""
from __future__ import annotations

import struct

import pytest

import ap_eap_model as M


def new_sm(eap_id: int = 1, **kw) -> M.ApEapSm:
    sm = M.ApEapSm(**kw)
    sm.open_session(eap_id)
    return sm


def send(sm: M.ApEapSm, payload: bytes = b"", *, declared=None, mf=True) -> M.Result:
    return sm.process_sta_msg(
        M.build_frame(sm.eap_id, payload, declared=declared, mf=mf))


# ---------------------------------------------------------------------------
# layout
# ---------------------------------------------------------------------------

def test_object_layout_matches_the_binary():
    """The field offsets come from the SPC115 decompilation of sub_2A95C."""
    assert M.STATE_SIZE == 0x1054
    assert M.FRAGS_OFF == 0x814
    # frags_received[0x800] ends exactly where total_bytes_to_recv starts
    assert M.FRAGS_OFF + M.WPS_EAP_DATA_MAX_LENGTH == M.FIELD["total_bytes_to_recv"]
    # the object ends exactly after eap_frag_threshold
    assert M.FIELD["eap_frag_threshold"] + 4 == M.STATE_SIZE


def test_field_offsets_are_contiguous_and_ordered():
    order = [
        "total_bytes_to_recv", "total_received", "next_frag_to_send", "frag_size",
        "ap_m2d_len", "ap_m2d_data", "flags", "last_sent", "last_sent_len",
        "resent_count", "last_check_time", "send_count", "mc_dev",
        "parse_msg", "send_data", "eap_frag_threshold",
    ]
    for prev, cur in zip(order, order[1:]):
        assert M.FIELD[cur] - M.FIELD[prev] == 4, f"{prev} -> {cur}"


# ---------------------------------------------------------------------------
# fingerprints
# ---------------------------------------------------------------------------

def test_cap_fragment_is_rejected_when_the_declared_total_exceeds_the_cap():
    """SPC115 caps the declared total at 0x800 before storing it.

    This is the build discriminator: the same frame gets FRAG_ACK on
    SPC130/SPC150 and EAP-Failure here.
    """
    sm = new_sm()
    r = send(sm, b"\x00" * 12, declared=0xFFFF)
    assert r.code == M.EAP_FAILURE
    assert sm.tx == []


def test_cap_fragment_gets_a_fack_when_the_declared_total_fits():
    sm = new_sm()
    r = send(sm, b"\x00" * 12, declared=0x800)
    assert r.code == M.WPS_CONT
    assert [t.kind for t in sm.tx] == ["fack"]
    assert sm.field("total_bytes_to_recv") == 0x800


def test_same_frame_is_accepted_without_the_cap():
    """SPC130/SPC150 have no cap branch at all."""
    sm = new_sm()
    sm.cap_declared_total = False
    r = send(sm, b"\x00" * 12, declared=0xFFFF)
    assert r.code == M.WPS_CONT
    assert sm.field("total_bytes_to_recv") == 0xFFFF


def test_first_fragment_without_lf_fails():
    sm = new_sm()
    r = send(sm, b"\x00" * 12, declared=None)
    assert r.code == M.EAP_FAILURE


def test_zero_length_first_fragment_fails_the_length_check():
    """total_received == 0 makes (total_received - 14) wrap, so the sum is
    huge for short payloads and the check rejects the frame."""
    sm = new_sm()
    r = send(sm, b"", declared=0xFFFF)
    assert r.code == M.EAP_FAILURE


# ---------------------------------------------------------------------------
# send accounting
# ---------------------------------------------------------------------------

def test_fack_increments_eap_id_and_takes_over_last_sent():
    sm = new_sm(1)
    send(sm, b"\x00" * 12, declared=0x800)
    assert sm.eap_id == 2
    assert sm.field("last_sent") == sm.msg_to_send_addr
    assert sm.field("last_sent_len") == M.WPS_DATA_OFFSET


def test_retransmission_one_id_behind_is_ignored():
    sm = new_sm(1)
    send(sm, b"\x00" * 12, declared=0x800)
    before = sm.field("total_received")
    r = sm.process_sta_msg(M.build_frame(1, b"\x00" * 12, declared=0x800, mf=True))
    assert r.code == M.WPS_CONT
    assert "retransmission" in r.note
    assert sm.field("total_received") == before


def test_a_fragment_with_a_wild_id_is_accepted_while_reassembling():
    """sta_retrans() accepts any id except eap_id-1 while REASSEMBLING is
    true, so the live probes can open a chain at an arbitrary id."""
    sm = new_sm(1)
    r = sm.process_sta_msg(M.build_frame(7, b"\x00" * 12, declared=0x800, mf=True))
    assert r.code == M.WPS_CONT
    assert [t.kind for t in sm.tx] == ["fack"]
    assert sm.field("total_bytes_to_recv") == 0x800
    assert sm.eap_id == 2


def test_a_non_fragment_with_a_wild_id_is_rejected():
    sm = new_sm(1)
    r = sm.process_sta_msg(M.build_frame(7, b"\x00" * 12))
    assert r.code == M.WPS_ERR_GENERIC
    assert sm.tx == []


# ---------------------------------------------------------------------------
# the overflow
# ---------------------------------------------------------------------------

def test_copy_reaches_the_tail_fields():
    sm = new_sm(1)
    send(sm, b"A" * 1398, declared=0x800)
    send(sm, b"B" * 636)
    assert sm.field("total_received") == 0x800

    # 8 bytes at 0x800 land on total_bytes_to_recv and total_received
    send(sm, struct.pack(">I", 0xFFFFFFFF) + struct.pack(">I", 0x00000830))
    assert sm.field("total_bytes_to_recv") == 0xFFFFFFFF
    assert sm.field("total_received") == 0x838


def test_spc115_cap_is_bypassable_in_four_fragments():
    """The 0x800 guard only runs while total_bytes_to_recv is zero, and the
    first reachable offset past the array *is* total_bytes_to_recv."""
    sm = new_sm(1)
    send(sm, b"A" * 1398, declared=0x800)
    send(sm, b"B" * 636)
    send(sm, struct.pack(">I", 0xFFFFFFFF) + struct.pack(">I", 0x00000830))
    send(sm, struct.pack(">I", 0xDEADBEEF))
    assert sm.field("send_data") == 0xDEADBEEF


def test_overflow_payload_places_bytes_at_field_offsets():
    payload = M.overflow_payload({0x81C: b"\x11\x22\x33\x44"}, filler=0x41)
    assert len(payload) == 0x81C + 4 - M.WPS_HDR_LEN
    assert payload[0x81C - M.WPS_HDR_LEN:][:4] == b"\x11\x22\x33\x44"
    assert payload[0] == 0x41


def test_overflow_payload_rejects_unreachable_offsets():
    with pytest.raises(ValueError):
        M.overflow_payload({0x08: b"\x00"})


def test_fragment_payload_splits_at_the_threshold():
    assert [len(c) for c in M.fragment_payload(bytes(1400))] == [1398, 2]
    assert [len(c) for c in M.fragment_payload(bytes(1398))] == [1398]
    assert [len(c) for c in M.fragment_payload(b"")] == [0]


# ---------------------------------------------------------------------------
# completion and the resend primitive
# ---------------------------------------------------------------------------

def test_default_protocol_always_sends_and_clobbers_last_sent():
    """The pessimistic completion: whatever the overflow wrote to last_sent is
    gone by the time the daemon finishes answering. This is the failure mode
    that killed the first resend design."""
    sm = new_sm(1)
    send(sm, b"A" * 1398, declared=0x800)
    send(sm, b"B" * 636)
    send(sm, struct.pack(">I", 0xFFFFFFFF) + struct.pack(">I", 0x00000814))
    assert sm.field("total_received") == 0x81C
    payload = struct.pack(">I", 0x81F0D000) + struct.pack(">I", 64) + b"\x00" * 8
    send(sm, payload, mf=False)
    assert sm.field("last_sent") == sm.msg_to_send_addr + M.EAP_WPS_LF_OFFSET
    assert sm.field("last_sent") != 0x81F0D000


def test_quiet_completion_preserves_last_sent():
    """If wps_processMsg returns WPS_CONT the daemon sends nothing, and the
    corrupted last_sent survives to the timer."""
    sm = M.ApEapSm(protocol=lambda data, n: M.WPS_CONT)
    sm.open_session(1)
    sm.m.map_region(0x81F0D000, bytes(64))
    send(sm, b"A" * 1398, declared=0x800)
    send(sm, b"B" * 636)
    # clobber sets total_received = 0x814, and the copy advances it by 8, so
    # the next fragment starts exactly on last_sent at 0x81C
    send(sm, struct.pack(">I", 0xFFFFFFFF) + struct.pack(">I", 0x00000814))
    assert sm.field("total_received") == 0x81C
    payload = struct.pack(">I", 0x81F0D000) + struct.pack(">I", 64) + b"\x00" * 8
    r = send(sm, payload, mf=False)
    assert r.code == M.WPS_CONT
    assert sm.field("last_sent") == 0x81F0D000
    assert sm.field("last_sent_len") == 64


def test_resend_reads_from_last_sent_without_rewriting_the_header():
    sm = M.ApEapSm(protocol=lambda data, n: M.WPS_CONT)
    sm.open_session(1)
    sm.m.map_region(0x81F0D000, bytes(range(64)))
    sm.set_field("last_sent", 0x81F0D000)
    sm.set_field("last_sent_len", 64)
    sm.resend_last_sent()
    assert sm.tx[-1].kind == "resend"
    assert sm.tx[-1].data == bytes(range(64))
    assert sm.field("resent_count") == 1


def test_timer_needs_send_count_quiet_for_five_seconds():
    sm = M.ApEapSm()
    sm.open_session(1)
    sm.set_field("last_sent", sm.msg_to_send_addr)
    sm.set_field("last_sent_len", 32)
    sm.set_field("send_count", 1)
    sm.check_timer(100)                       # consumes the send counter
    assert sm.field("resent_count") == 0
    assert sm.check_timer(103) == M.WPS_CONT  # not yet five seconds
    assert sm.field("resent_count") == 0
    assert sm.check_timer(105) == M.WPS_CONT  # fires
    assert sm.field("resent_count") == 1


def test_timer_gives_up_after_the_resend_budget():
    sm = M.ApEapSm()
    sm.open_session(1)
    sm.set_field("last_sent", sm.msg_to_send_addr)
    sm.set_field("last_sent_len", 32)
    sm.set_field("resent_count", M.EAP_MAX_RESEND_COUNT + 1)
    assert sm.process_timeout() == M.EAP_TIMEOUT


def test_timer_with_no_pending_message_times_out():
    sm = M.ApEapSm()
    sm.open_session(1)
    sm.set_field("last_sent_len", 0)
    assert sm.process_timeout() == M.EAP_TIMEOUT
