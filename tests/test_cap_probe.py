"""The cap probe's declared-total field.

`cap_frame` is the affectedness test: one 12-byte MF|LF fragment, in bounds, no
overflow writes. Its only tunable is the LF declared total, and that field is
load-bearing on builds that cap it — Huawei SPC115 rejects anything above
0x800 before storing it, so a 0xFFFF probe returns EAP-Failure on a device that
is in fact vulnerable. These tests pin the field so that stays true.
"""
from __future__ import annotations

import pytest

M = pytest.importorskip("wifit3.dot11.wsc.messages")
W = pytest.importorskip("wifit3_wpsplinter")

# The frame returned by _wsc() is an EAPOL payload, not a full 802.11 frame:
#   +0 EAPOL version | +1 type | +2..3 length
#   +4 EAP code | +5 id | +6..7 length | +8 type
#   +9..11 vendor id | +12..15 vendor type
#   +16 opcode | +17 flags | +18..19 LF total | +20.. payload
OPCODE_OFF = 16
FLAGS_OFF = 17
LF_OFF = 18


def lf_field(frame: bytes) -> int:
    return int.from_bytes(frame[LF_OFF:LF_OFF + 2], "big")


def test_cap_frame_carries_more_and_length_flags():
    f = W.cap_frame(1)
    assert f[OPCODE_OFF] == M.WSC_MSG
    assert f[FLAGS_OFF] & M.WSC_FLAG_LENGTH_FIELD
    assert f[FLAGS_OFF] & M.WSC_FLAG_MORE_FRAGMENTS


def test_cap_frame_defaults_to_the_uncapped_probe():
    assert lf_field(W.cap_frame(1)) == 0xFFFF


def test_cap_frame_honours_an_explicit_declared_total():
    assert lf_field(W.cap_frame(1, 0x800)) == 0x800
    assert lf_field(W.cap_frame(1, 0x1234)) == 0x1234


def test_cap_frame_payload_is_in_bounds():
    """12 bytes lands at frags_received[14..25] — inside the array, by design."""
    f = W.cap_frame(1)
    payload = f[LF_OFF + 2:]
    assert len(payload) == 12
    assert payload == b"\x00" * 12


def test_cap_frame_rejects_a_declared_total_that_does_not_fit():
    with pytest.raises(OverflowError):
        W.cap_frame(1, 0x10000)


def test_eap_id_wraps():
    assert W.cap_frame(256)[5] == 0
    assert W.cap_frame(257)[5] == 1
