#!/usr/bin/env python3
"""Verify a WPA2 passphrase against a live AP, without joining the network.

Runs wifit3's own VerifyPskCampaign headless: associate with a forced PSK AKM,
answer the AP's M1 with an M2 whose MIC is derived from the candidate passphrase,
and treat an M3 as proof.

  M3 received          -> the passphrase is correct (the AP only sends M3 after
                          accepting our MIC)
  M1 re-sent x3        -> wrong passphrase
  4-way-handshake-timeout deauth -> wrong passphrase (hostapd's retry limit)

Nothing is written to the target. One association, one M1/M2 exchange.

Usage, from the wifit3 checkout:
    uv run python ../research/wpsplinter/verify_psk.py 98:9d:5d:xx:xx:xx \
        --ssid unit-a --channel 1 --psk <redacted:unit-a-psk>
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from wifit3.campaigns.verify.campaign import VerifyOutcome  # noqa: E402
from wifit3.campaigns.verify.psk import VerifyPskCampaign  # noqa: E402
from wifit3.device.manager import wlan_ifaces  # noqa: E402
from wifit3.models import AccessPoint  # noqa: E402
from wifit3.wlan.array import WlanArray  # noqa: E402

BEACON_SETTLE_S = 1.5


async def run(args) -> int:
    ifaces = wlan_ifaces()
    if not ifaces:
        print("[-] no supported USB adapter present")
        return 1
    iface = ifaces[0]
    if args.card:
        match = [i for i in ifaces if args.card.lower() in f"{i.name} {i.description}".lower()]
        if not match:
            print(f"[-] no card matches {args.card!r}")
            return 1
        iface = match[0]
    try:
        if not await iface.connect():
            print("[-] adapter connect failed")
            return 1
    except Exception as exc:
        print(f"[-] adapter connect failed: {exc}")
        return 1

    bssid = args.bssid.lower()
    array = WlanArray()
    array.attach(iface)

    ok = True
    try:
        await iface.set_channel(args.channel)
        # Let the sink ingest a few beacons so the AP object carries its real
        # RSN IE (the AKM we force has to match what the AP advertises).
        await asyncio.sleep(BEACON_SETTLE_S)
        ap = array.access_points.get(bssid)
        if ap is None:
            print(f"[*] no beacon seen for {bssid}; using the CLI values")
            ap = AccessPoint(bssid=bssid, ssid=args.ssid, channel=args.channel)
        else:
            print(f"[*] beacon: ssid={ap.ssid!r} ch={ap.channel} "
                  f"rsn={'yes' if ap.rsn_ie else 'no'}")
        if args.ssid and ap.ssid != args.ssid:
            print(f"[!] ssid mismatch: beacon says {ap.ssid!r}, arg says {args.ssid!r}")
        ap.last_seen = time.time()

        print(f"[*] verifying PSK {args.psk!r} against {bssid} ({ap.ssid})")
        campaign = VerifyPskCampaign(array, ap, args.psk)
        if not campaign.run():
            print("[-] another campaign holds the radio")
            return 1
        await campaign._task

        outcome = campaign.outcome
        print(f"[=] outcome: {outcome.name if outcome else 'none'}"
              + (f"  ({campaign.error})" if campaign.error else ""))
        if outcome is VerifyOutcome.VERIFIED:
            print("[+] M3 received — the passphrase is CORRECT")
            ok = True
        elif outcome is VerifyOutcome.REJECTED:
            print("[-] the AP did not accept the MIC — passphrase is WRONG")
            ok = False
        else:
            print("[?] inconclusive — retry once before drawing a conclusion")
            ok = False
    finally:
        try:
            await iface.close()
        except Exception:
            pass
    return 0 if ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("bssid")
    parser.add_argument("--ssid", default="")
    parser.add_argument("--channel", type=int, default=1)
    parser.add_argument("--psk", required=True, help="candidate passphrase")
    parser.add_argument("--card", default="")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
