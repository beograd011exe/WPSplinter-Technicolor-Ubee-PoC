#!/usr/bin/env python3
"""Passive beacon sweep — find a target by SSID and learn its BSSID/channel.

wifit3 has no scan API, so this hops channels in monitor mode and parses
beacons directly. Everything comes out of the frame: BSSID, SSID, DS channel,
the RSN/WPA IEs, and the WPS vendor IE (00:50:F2 type 4) with its device
password id and config methods.

usage:
  uv run python ..\\research\\wpsplinter\\probe_scan.py --ssid unit-b
  uv run python ..\\research\\wpsplinter\\probe_scan.py            # list everything
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from wifit3.device.manager import wlan_ifaces  # noqa: E402

FRAME_BEACON = 0x80
FRAME_PROBE_RESP = 0x50
WPS_OUI = b"\x00\x50\xf2"
WPS_TYPE = 4


def parse_ies(body: bytes) -> dict:
    ies: dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(body):
        eid = body[i]
        elen = body[i + 1]
        if i + 2 + elen > len(body):
            break
        ies.setdefault(eid, body[i + 2:i + 2 + elen])
        i += 2 + elen
    return ies


def wps_summary(vendor: bytes) -> str:
    """Decode the WPS IE far enough to name the version, state and password id."""
    if len(vendor) < 10 or vendor[:3] != WPS_OUI or vendor[3] != WPS_TYPE:
        return ""
    out = []
    i = 4
    while i + 4 <= len(vendor):
        attr = int.from_bytes(vendor[i:i + 2], "big")
        alen = int.from_bytes(vendor[i + 2:i + 4], "big")
        val = vendor[i + 4:i + 4 + alen]
        if attr == 0x1044 and len(val) == 1:
            out.append(f"state=0x{val[0]:02x}")
        elif attr == 0x1012 and len(val) == 2:
            out.append(f"pwid={int.from_bytes(val, 'big')}")
        elif attr == 0x1008 and len(val) == 2:
            out.append(f"methods=0x{int.from_bytes(val, 'big'):04x}")
        elif attr == 0x104A and len(val) == 1:
            out.append(f"ver=0x{val[0]:02x}")
        elif attr == 0x1047 and len(val) == 16:
            out.append(f"uuid={val.hex()}")
        i += 4 + alen
    return " ".join(out)


def security(body: bytes) -> str:
    """Classify from the raw IEs; IE 221 is the WPS IE as often as it is WPA."""
    tags = []
    i = 0
    while i + 2 <= len(body):
        eid, elen = body[i], body[i + 1]
        if i + 2 + elen > len(body):
            break
        if eid == 48:
            tags.append("WPA2/RSN")
        elif eid == 221 and elen >= 4 \
                and body[i + 2:i + 6] == b"\x00\x50\xf2\x01":
            tags.append("WPA/vendor")
        i += 2 + elen
    if not tags:
        tags.append("open/WEP")
    return ",".join(dict.fromkeys(tags))


def handle(pkt, seen: dict, wanted: str | None) -> None:
    frame = pkt.raw
    if len(frame) < 36:
        return
    fc = frame[0]
    if fc not in (FRAME_BEACON, FRAME_PROBE_RESP):
        return
    bssid = frame[16:22]
    if bssid[0] & 1:
        return
    rssi = getattr(pkt, "rssi", None)
    body = frame[36:]
    ies = parse_ies(body)
    ssid_raw = ies.get(0, b"")
    ssid = ssid_raw.decode("utf-8", "replace").replace("\x00", "")
    if wanted and ssid.lower() != wanted.lower():
        return
    key = bssid.hex()
    if key in seen:
        return
    ch_ie = ies.get(3)
    ch = ch_ie[0] if ch_ie else 0          # a zero-length DS IE is legal; index nothing
    vendor = b""
    # vendor IEs repeat; parse_ies keeps the first of each eid, so walk raw
    i = 0
    while i + 2 <= len(body):
        eid, elen = body[i], body[i + 1]
        if eid == 221 and body[i + 2:i + 5] == WPS_OUI and i + 6 <= len(body):
            if body[i + 5] == WPS_TYPE:
                vendor = body[i + 2:i + 2 + elen]
                break
        i += 2 + elen
    wps = wps_summary(vendor)
    sec = security(body)
    seen[key] = (ssid, ch, sec, wps, rssi)
    level = f"{rssi} dBm" if rssi is not None else "rssi ?"
    print(f"  {':'.join(f'{b:02x}' for b in bssid)}  ch{ch:<3} {ssid!r:<24} "
          f"{sec:<12} {level:<9} {wps}")


async def run(args) -> int:
    ifaces = wlan_ifaces()
    if not ifaces:
        print("[-] no supported USB adapter")
        return 1
    iface = ifaces[0]
    try:
        if not await iface.connect():
            print("[-] adapter connect failed")
            return 1
    except Exception as exc:
        print(f"[-] adapter connect failed: {exc}")
        return 1

    seen: dict[str, tuple] = {}
    iface.register_rx_callback(lambda pkt: handle(pkt, seen, args.ssid))
    channels = args.channels or list(range(1, 14))
    print(f"[*] sweeping {channels} for {args.dwell:.1f}s each"
          + (f", looking for {args.ssid!r}" if args.ssid else ""))
    try:
        for _ in range(args.rounds):
            for ch in channels:
                await iface.set_channel(ch)
                await asyncio.sleep(args.dwell)
        if not seen:
            print("[-] nothing seen")
            return 1
        print(f"[=] {len(seen)} BSSID(s)")
        return 0
    finally:
        try:
            await iface.close()
        except Exception:
            pass


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ssid", default=None, help="only report this SSID")
    p.add_argument("--channels", type=lambda s: [int(c) for c in s.split(",")], default=None)
    p.add_argument("--dwell", type=float, default=0.45)
    p.add_argument("--rounds", type=int, default=2)
    args = p.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
