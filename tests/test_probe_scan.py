"""Beacon security classification — ``probe_scan.security``.

Every WPS AP was previously labelled "WPA/vendor" because IE 221 matched the
WPS vendor IE. Only the Microsoft WPA OUI counts now.
"""
from __future__ import annotations

import pytest

scan = pytest.importorskip("probe_scan")


def ie(eid: int, payload: bytes) -> bytes:
    return bytes([eid, len(payload)]) + payload


def test_wps_only_is_not_labelled_wpa():
    body = ie(0, b"test") + ie(221, b"\x00\x50\xf2\x04" + b"\x00" * 6)
    assert scan.security(body) == "open/WEP"


def test_rsn_is_wpa2():
    body = ie(48, b"\x01\x00") + ie(221, b"\x00\x50\xf2\x04\x00")
    assert scan.security(body) == "WPA2/RSN"


def test_microsoft_wpa_vendor_ie_is_wpa():
    body = ie(221, b"\x00\x50\xf2\x01\x01\x00")
    assert scan.security(body) == "WPA/vendor"


def test_rsn_and_wpa_are_both_reported():
    body = ie(48, b"\x01\x00") + ie(221, b"\x00\x50\xf2\x01\x01\x00")
    assert scan.security(body) == "WPA2/RSN,WPA/vendor"


# ---------------------------------------------------------------------------
# beacon parsing
# ---------------------------------------------------------------------------

class _Pkt:
    def __init__(self, raw: bytes):
        self.raw = raw
        self.rssi = -50


def _beacon(ies: bytes) -> bytes:
    frame = bytearray(36)                     # 24-byte MAC header + 12 fixed
    frame[0] = 0x80                           # beacon
    frame[16:22] = bytes.fromhex("020000000001")
    return bytes(frame) + ies


def test_zero_length_channel_ie_does_not_crash():
    """parse_ies returns b'' for a zero-length DS IE; handle must not index it."""
    seen = {}
    scan.handle(_Pkt(_beacon(ie(0, b"test") + ie(3, b""))), seen, None)
    (ssid, ch, _sec, _wps, _rssi), = seen.values()
    assert ssid == "test"
    assert ch == 0
