"""The static builder must produce chains the reassembler will actually accept.

The previous revision emitted one oversized frame per overflow and a hardcoded
final FACK id. Both fail silently on a live target: the daemon drops an EAP
frame larger than the fragment threshold, and a wrong id is discarded as a
retransmission. These tests pin the properties that make the difference.
"""
from __future__ import annotations

from types import SimpleNamespace

import ap_eap_model as M
import wpsplinter as W

SRC = bytes.fromhex("020000000001")
DST = bytes.fromhex("020000000002")


def build(kind, **kw):
    args = SimpleNamespace(mf=kw.pop("mf", True), writes=kw.pop("writes", {}))
    for key, val in kw.items():
        setattr(args, key, val)
    return W.build(kind, SRC, DST, 1, args)


def payload_len(frame: bytes) -> int:
    """WPS data bytes carried by a frame, excluding the LF field."""
    lf = 2 if frame[31] & W.FLAG_LF else 0
    return len(frame) - W.EAPOL_HEADER_LEN - W.WPS_HDR_LEN - lf


def uncapped() -> M.ApEapSm:
    """The builder targets the live Ubee build, which has no declared-total cap."""
    sm = M.ApEapSm()
    sm.cap_declared_total = False
    return sm


def ids(frames):
    return [f[19] for f in frames]


def opcodes(frames):
    return [f[30] for f in frames]


# ---------------------------------------------------------------------------
# framing
# ---------------------------------------------------------------------------

def test_no_frame_exceeds_the_fragment_threshold():
    frames = build("leak", next_frag=0x81F0D000, frag_size=64, advance=W.FRAG_MAX)
    for f in frames[1:]:
        assert payload_len(f) <= W.FRAG_MAX, f"frame of {payload_len(f)} payload bytes"


def test_only_the_first_fragment_carries_the_length_field():
    frames = build("write", writes={0x838: b"\xde\xad\xbe\xef"})
    assert frames[1][31] & W.FLAG_LF
    for f in frames[2:]:
        assert not f[31] & W.FLAG_LF


def test_intermediate_fragments_carry_more_fragments():
    frames = build("leak", next_frag=0x81F0D000, frag_size=64, advance=W.FRAG_MAX)
    body = frames[1:-1]                      # drop identity and FACK
    for f in body[:-1]:
        assert f[31] & W.FLAG_MF


def test_write_can_clear_mf_on_the_last_fragment():
    frames = build("write", writes={0x838: b"\xde\xad\xbe\xef"}, mf=False)
    assert not frames[-1][31] & W.FLAG_MF


# ---------------------------------------------------------------------------
# derived EAP ids
# ---------------------------------------------------------------------------

def test_fragment_ids_are_derived_from_the_session_id():
    frames = build("write", writes={0x838: b"\xde\xad\xbe\xef"})
    assert ids(frames[1:]) == [2, 3]


def test_leak_fack_uses_the_id_after_the_last_fragment():
    frames = build("leak", next_frag=0x81F0D000, frag_size=64, advance=W.FRAG_MAX)
    fragments = frames[1:-1]
    assert ids(frames[-1:]) == [1 + 1 + len(fragments)]
    assert opcodes(frames[-1:]) == [W.WSC_FRAG_ACK]


def test_ids_wrap_at_256():
    args = SimpleNamespace(writes={0x838: b"\xde\xad\xbe\xef"}, mf=True)
    frames = W.build("write", SRC, DST, 255, args)
    assert ids(frames[1:]) == [0, 1]


def test_probe_wraps_the_eap_id_at_256():
    frames = W.build("probe", SRC, DST, 255, SimpleNamespace())
    assert ids(frames) == [255, 0]


def test_cap_wraps_the_eap_id_at_256():
    frames = W.build("cap", SRC, DST, 255, SimpleNamespace())
    assert ids(frames) == [255, 0]


def test_leak_frag_size_defaults_to_a_value_the_builder_accepts():
    """No --frag-size must still build; the default reads advance-1 bytes."""
    frames = build("leak", next_frag=0x81F0D000, frag_size=None, advance=W.FRAG_MAX)
    sm = uncapped()
    sm.open_session(2)
    for f in frames[1:-1]:
        sm.process_sta_msg(f)
    assert sm.field("frag_size") == W.FRAG_MAX + (W.FRAG_MAX - 1)


# ---------------------------------------------------------------------------
# payload placement
# ---------------------------------------------------------------------------

def test_write_payload_lands_on_the_field_offset():
    frames = build("write", writes={0x838: b"\xde\xad\xbe\xef"}, mf=False)
    payload = b"".join(f[W.EAPOL_HEADER_LEN + W.WPS_HDR_LEN:] for f in frames[1:])
    # first fragment also carries the 2-byte LF
    payload = payload[2:]
    assert payload[0x838 - M.WPS_HDR_LEN:0x838 - M.WPS_HDR_LEN + 4] == b"\xde\xad\xbe\xef"


# ---------------------------------------------------------------------------
# the chain actually drives the reassembler
# ---------------------------------------------------------------------------

def test_built_chain_reaches_send_data_in_the_model():
    """End-to-end: frames from the builder, consumed by the model."""
    frames = build("write", writes={0x838: b"\xde\xad\xbe\xef"}, mf=False)
    sm = uncapped()
    sm.open_session(2)                       # builder starts at eap_id + 1
    for f in frames[1:]:
        sm.process_sta_msg(f)
    assert sm.field("send_data") == 0xDEADBEEF


def test_built_leak_chain_leaves_the_pointer_armed():
    target, length, advance = 0x81F0D000, 64, W.FRAG_MAX
    frames = build("leak", next_frag=target, frag_size=length, advance=advance)
    sm = uncapped()
    sm.open_session(2)
    for f in frames[1:-1]:
        sm.process_sta_msg(f)
    assert sm.field("next_frag_to_send") == target - advance
    assert sm.field("frag_size") == advance + length
    # the trailing FACK is what makes sendNextFrag read from the armed pointer
    sm.process_sta_msg(frames[-1])
    assert sm.tx[-1].kind == "frag"
    assert sm.tx[-1].addr == target - M.WPS_DATA_OFFSET


def test_arm_mode_puts_the_command_in_the_source_mac():
    args = SimpleNamespace(writes={}, mf=True, cmd="ls;#", system_plt=0x9AB4)
    frames = W.build("arm", SRC, DST, 1, args)
    assert frames[0][6:12] == b"ls;#\x00\x00"
    sm = uncapped()
    sm.open_session(2)
    for f in frames[1:]:
        sm.process_sta_msg(f)
    assert sm.field("send_data") == 0x9AB4
