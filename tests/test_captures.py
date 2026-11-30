"""Capture-file naming for the WPSplinter probes."""
from __future__ import annotations

import pytest

captures = pytest.importorskip("probe_captures")


def test_ssids_are_sanitized():
    assert captures.safe_ssid("7EC1AB") == "7EC1AB"
    assert captures.safe_ssid("Guest Net guest/1") == "Guest_Net_guest_1"
    assert captures.safe_ssid("") == "unknown"
    assert len(captures.safe_ssid("A" * 64)) == 32


def test_ptr_names_carry_the_ssid_and_live_in_captures(tmp_path, monkeypatch):
    monkeypatch.setattr(captures, "CAPTURES_DIR", tmp_path)
    path = captures.capture_path("ptr", "178FDF", 0x8468CC18, when="20261110-195321")
    assert path == tmp_path / "ptr_178FDF_8468cc18_20261110-195321.bin"
    assert path.parent.exists()


def test_tag_is_kept_for_chain_files(tmp_path, monkeypatch):
    monkeypatch.setattr(captures, "CAPTURES_DIR", tmp_path)
    path = captures.capture_path("chain", "7EC1AB", 0x81F0D7AC, tag="2",
                                 when="20261110-195321")
    assert path.name == "chain_7EC1AB_81f0d7ac_2_20261110-195321.bin"
