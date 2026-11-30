#!/usr/bin/env python3
"""Find the forged MAC occupying the daemon's single STA slot.

The daemon retransmits its pending WPS request to the stuck station. Sniff
EAPOL frames from the AP that are addressed to a unicast MAC that is not ours
and print the destinations.
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from wifit3.campaigns.auth_assoc import build_client_leaving  # noqa: E402
from wifit3.device.manager import wlan_ifaces  # noqa: E402
from wifit3.dot11 import str_to_mac  # noqa: E402
from wifit3.dot11.wsc import messages as M  # noqa: E402
from wifit3.models import AccessPoint  # noqa: E402

LLC_SNAP_EAPOL = bytes.fromhex("aaaa03000000888e")


async def run(args) -> int:
    ifaces = wlan_ifaces()
    if not ifaces:
        print("[-] no supported USB adapter")
        return 1
    iface = ifaces[0]
    if not await iface.connect():
        print("[-] adapter connect failed")
        return 1
    ap = AccessPoint(bssid=args.bssid.lower(), ssid=args.ssid, channel=args.channel, wps=True)
    bssid = str_to_mac(ap.bssid)
    await iface.set_channel(ap.channel)
    fake = await iface.set_fake_mac(args.mac or None, bssid)
    if fake is None:
        print("[-] adapter cannot active-monitor")
        return 1
    our_mac = str_to_mac(fake)
    print(f"[*] our MAC {fake}")

    seen = {}

    def cb(pkt) -> None:
        f = pkt.raw
        if len(f) < 40:
            return
        dst, src = f[4:10], f[10:16]
        if src != bssid or dst == our_mac or dst[0] & 1:
            return
        if LLC_SNAP_EAPOL not in f[16:40]:
            return
        key = dst.hex()
        seen[key] = seen.get(key, 0) + 1

    iface.register_rx_callback(cb)
    try:
        for i in range(args.rounds):
            await iface.send_no_wait(
                M.build_data_frame(bssid, our_mac, bssid, M.eapol_start()))
            await asyncio.sleep(args.interval)
        print("[=] EAPOL destinations seen (dst: frames):")
        for k, v in sorted(seen.items(), key=lambda kv: -kv[1]):
            mac = ":".join(k[i:i + 2] for i in range(0, 12, 2))
            print(f"    {mac}  {v}")
        if not seen:
            print("    none — the daemon sent nothing to another station")
        return 0
    finally:
        try:
            await iface.send_no_wait(build_client_leaving(bssid, our_mac))
        finally:
            try:
                await iface.clear_fake_mac()
            except Exception:
                pass
            try:
                await iface.close()
            except Exception:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bssid")
    parser.add_argument("--ssid", default="")
    parser.add_argument("--channel", type=int, default=6)
    parser.add_argument("--mac", default="")
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
