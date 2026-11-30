"""Candidate matching in ``probe_bss_scan``.

These cover the parts that decide whether a hit is reported at all: the PIN
ordering, the passphrase filter, and the chunk-boundary overlap. Every one of
them used to lose real candidates silently, which is the worst failure mode
for a scanner -- "nothing found" reads as "nothing there".

The module imports ``probe_dump``, which pulls in wifit3's USB layer, so the
file is skipped when that checkout is not importable.
"""
from __future__ import annotations

import hashlib

import pytest

scan = pytest.importorskip("probe_bss_scan")


# ---------------------------------------------------------------------------
# PINs
# ---------------------------------------------------------------------------

def test_pin_checksum_accepts_a_known_good_pin():
    assert scan.pin_is_valid("12345670")
    assert scan.pin_is_valid("00000000")
    assert scan.pin_is_valid("12345678") is False


def test_broadcom_default_is_labelled_broadcom_default():
    """12345670 passes the checksum, so a checksum-first branch made the
    "broadcom default" label unreachable."""
    hits = scan.scan_chunk(0x1000, b"\x00" + b"12345670" + b"\x00")
    pins = [(h[0], h[2], h[3]) for h in hits if h[1] == "PIN"]
    assert pins == [(0x1001, "12345670", "broadcom default")]


def test_a_checksum_valid_pin_is_labelled_checksum_ok():
    body = "8765432"
    pin = body + str(scan.pin_checksum(body))
    hits = scan.scan_chunk(0, b"\x00" + pin.encode() + b"\x00")
    pins = [(h[2], h[3]) for h in hits if h[1] == "PIN"]
    assert pins == [(pin, "checksum ok (checksum only)")]


def test_a_pin_next_to_a_pin_key_is_ranked_first():
    body = "8765432"
    pin = body + str(scan.pin_checksum(body))
    hits = scan.scan_chunk(0, b"\x00wps_device_pin=" + pin.encode() + b"\x00")
    pins = [h for h in hits if h[1] == "PIN"]
    assert pins
    assert "pin key nearby" in pins[0][3]
    assert scan.hit_rank(pins[0]) == 1


def test_a_checksum_valid_digit_run_inside_hex_is_not_a_pin():
    body = "8765432"
    pin = body + str(scan.pin_checksum(body))
    hits = scan.scan_chunk(0, b"ab" + pin.encode() + b"cd\x00")
    assert [h for h in hits if h[1] == "PIN"] == []


def test_a_bad_checksum_pin_is_not_reported():
    body = "1234567"
    bad = (scan.pin_checksum(body) + 1) % 10
    hits = scan.scan_chunk(0, b"\x00" + (body + str(bad)).encode() + b"\x00")
    assert [h for h in hits if h[1] == "PIN"] == []


def test_a_nine_digit_run_is_not_a_pin():
    hits = scan.scan_chunk(0, b"\x00" + b"123456701" + b"\x00")
    assert [h for h in hits if h[1] == "PIN"] == []


# ---------------------------------------------------------------------------
# passphrases
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "correcthorsebattery",      # letters only
    "my home network",          # spaces
    "Tr0ub4dor&3",
    "PASSWORD",
    "abcdefgh",
])
def test_valid_passphrase_shapes_are_accepted(text):
    assert scan.passphrase_shaped(text) is True


@pytest.mark.parametrize("text", [
    "wps_device_pin",           # nvram key
    "wpa_psk",
    "lan_ipaddr",
    "short",                    # under 8 chars
    "x" * 64,                   # over 63 chars
    "12345678",                 # no letter
    "bad\x00char",              # not printable
])
def test_non_passphrase_shapes_are_rejected(text):
    assert scan.passphrase_shaped(text) is False


def test_a_passphrase_with_spaces_is_reported():
    hits = scan.scan_chunk(0, b"\x00" + b"my home network\x00")
    assert [h[2] for h in hits if h[1] == "STR"] == ["my home network"]


def test_an_alphabetic_only_passphrase_is_reported():
    hits = scan.scan_chunk(0, b"\x00" + b"correcthorsebattery\x00")
    assert [h[2] for h in hits if h[1] == "STR"] == ["correcthorsebattery"]


def test_a_snake_case_passphrase_is_reported_as_low_confidence():
    """"my_home_network" is both a plausible PSK and nvram-key shaped; report
    it, but label the ambiguity instead of dropping it."""
    hits = scan.scan_chunk(0, b"\x00my_home_network\x00")
    strs = [(h[2], h[3]) for h in hits if h[1] == "STR"]
    assert strs == [("my_home_network", "nvram-key shape")]


def test_a_key_name_is_reported_as_low_confidence_not_dropped():
    hits = scan.scan_chunk(0, b"\x00wps_device_pin\x00")
    strs = [(h[2], h[3]) for h in hits if h[1] == "STR"]
    assert strs == [("wps_device_pin", "nvram-key shape")]


# ---------------------------------------------------------------------------
# chunk boundaries
# ---------------------------------------------------------------------------

def test_a_pin_split_across_chunks_is_found_once():
    scanner = scan.ChunkScanner()
    head = b"\x00" * 8 + b"1234"
    tail = b"5670" + b"\x00" * 8

    first, _, _ = scanner.feed(0x1000, head)
    second, base, _ = scanner.feed(0x1000 + len(head), tail)

    assert [h for h in first if h[1] == "PIN"] == []
    pins = [(h[0], h[2]) for h in second if h[1] == "PIN"]
    assert pins == [(0x1000 + 8, "12345670")]
    assert base == 0x1000


def test_a_psk_split_across_chunks_is_found():
    scanner = scan.ChunkScanner()
    psk = hashlib.sha256(b"wpsplinter").hexdigest().encode()   # 64 hex, no repeats
    cut = 40
    first, _, _ = scanner.feed(0x2000, b"\x00" * 4 + psk[:cut])
    second, _, _ = scanner.feed(0x2000 + 4 + cut, psk[cut:] + b"\x00")

    assert [h for h in first if h[1] == "PSK"] == []
    assert [h[2] for h in second if h[1] == "PSK"] == [psk.decode()]


def test_a_hit_in_the_carried_tail_is_not_reported_twice():
    scanner = scan.ChunkScanner()
    head = b"\x00" * 4 + b"12345670" + b"\x00" * 4
    first, _, _ = scanner.feed(0x3000, head)
    second, _, _ = scanner.feed(0x3000 + len(head), b"\x00" * 16)

    assert len([h for h in first if h[1] == "PIN"]) == 1
    assert [h for h in second if h[1] == "PIN"] == []


def test_the_carry_keeps_only_the_overlap():
    scanner = scan.ChunkScanner(overlap=16)
    scanner.feed(0x4000, b"A" * 64)
    assert len(scanner.carry) == 16
    assert scanner.carry == b"A" * 16


def test_a_pin_straddling_a_1024_byte_chunk_boundary_is_found():
    """The failure this guards against: chunk-at-a-time scanning never sees the
    value, and the window is reported clean."""
    image = bytearray(b"\x00" * 4096)
    image[1024 - 4:1024 + 4] = b"12345670"

    scanner = scan.ChunkScanner()
    hits = []
    for off in range(0, len(image), 1024):
        fresh, _, _ = scanner.feed(0x10000 + off, bytes(image[off:off + 1024]))
        hits.extend(fresh)

    pins = [(h[0], h[2]) for h in hits if h[1] == "PIN"]
    assert pins == [(0x10000 + 1020, "12345670")]


def test_a_passphrase_straddling_a_chunk_boundary_is_found():
    image = bytearray(b"\x00" * 2048)
    phrase = b"correcthorsebattery"
    start = 1024 - 5
    image[start:start + len(phrase) + 1] = phrase + b"\x00"

    scanner = scan.ChunkScanner()
    hits = []
    for off in range(0, len(image), 1024):
        fresh, _, _ = scanner.feed(0x20000 + off, bytes(image[off:off + 1024]))
        hits.extend(fresh)

    strings = [(h[0], h[2]) for h in hits if h[1] == "STR"]
    assert strings == [(0x20000 + start, phrase.decode())]


# ---------------------------------------------------------------------------
# PSK false positives
# ---------------------------------------------------------------------------

def test_padding_is_not_a_psk():
    assert [h for h in scan.scan_chunk(0, b"0" * 64) if h[1] == "PSK"] == []
    assert [h for h in scan.scan_chunk(0, b"f" * 64) if h[1] == "PSK"] == []


def test_a_repeated_pattern_is_not_a_psk():
    assert [h for h in scan.scan_chunk(0, b"abcd1234" * 8) if h[1] == "PSK"] == []


# ---------------------------------------------------------------------------
# strict mode: context-backed parser
# ---------------------------------------------------------------------------

def test_strict_scanner_reports_a_context_backed_psk_and_ignores_litter():
    base = 0x80001000
    buf = bytearray(0x300)

    def entry(header, name, value):
        name_b = name.encode() + b"\x00"
        value_b = value.encode() + b"\x00"
        name_off = header + 16
        value_off = name_off + len(name_b)
        size = 16 + len(name_b) + len(value_b)
        buf[header:header + 4] = size.to_bytes(4, "big")
        buf[header + 4:header + 8] = (base + name_off).to_bytes(4, "big")
        buf[header + 8:header + 12] = (base + value_off).to_bytes(4, "big")
        buf[header + 12:header + 16] = (0).to_bytes(4, "big")
        buf[name_off:name_off + len(name_b)] = name_b
        buf[value_off:value_off + len(value_b)] = value_b

    entry(0x10, "wl0_wpa_psk", "<redacted:7EC1AB-psk>")
    entry(0x80, "wl0_ssid", "7EC1AB")
    litter = b"BcmEventPublisher's mutex\x00"
    buf[0x120:0x120 + len(litter)] = litter

    scanner = scan.ChunkScanner(strict=True, ssid="7EC1AB")
    hits, _, _ = scanner.feed(base, bytes(buf))

    assert [(h[1], h[2]) for h in hits] == [("PSK", "<redacted:7EC1AB-psk>")]
    assert "high" in hits[0][3]
    assert "7EC1AB" in hits[0][3]
