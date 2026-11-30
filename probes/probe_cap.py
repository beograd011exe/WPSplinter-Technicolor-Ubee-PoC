#!/usr/bin/env python3
"""Run the WPSplinter cap probe (in-bounds patch check) against one BSSID.

Sends one 12-byte MF|LF fragment. Nothing is corrupted — the payload lands
inside frags_received — so this is the safe "is the vulnerable reassembler
live here" test.

Interpretation:
  FRAG_ACK    pre-2018 copy path answered -> affected
  EAP-Failure the reassembler rejected the frame. Three causes, and the probe
              cannot tell them apart on its own:
                - the build caps the declared total (Huawei SPC115 rejects
                  anything above 0x800 before storing it) -> retry --declared 0x800
                - patched build
                - not wps_monitor
  silence     WPS did not engage at all (disabled, no session window, or the
              daemon is wedged)

Usage, from the wifit3 checkout so its drivers/venv are used:
    uv run python ../research/wpsplinter/probe_cap.py 0c:b9:37:xx:xx:xx --ssid 178FDF --channel 6
    uv run python ../research/wpsplinter/probe_cap.py <bssid> --ssid <ssid> --declared 0x800
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wifit3_wpsplinter import fire  # noqa: E402

from wifit3.device.manager import wlan_ifaces  # noqa: E402
from wifit3.models import AccessPoint  # noqa: E402


async def run(args) -> int:
    ifaces = wlan_ifaces()
    if not ifaces:
        print("[-] no supported USB adapter present")
        return 1

    iface = ifaces[0]
    if args.card:
        match = [i for i in ifaces if args.card.lower() in f"{i.name} {i.description}".lower()]
        if not match:
            print(f"[-] no card matches {args.card!r}; found {[i.name for i in ifaces]}")
            return 1
        iface = match[0]

    print(f"[*] adapter: {iface.name} ({iface.description})")
    print(f"[*] target : {args.bssid}  ssid={args.ssid!r}  ch={args.channel}")
    print(f"[*] mode   : cap (12-byte LF|MF, declared=0x{args.declared:04x}; no overflow writes)")

    try:
        if not await iface.connect():
            print("[-] adapter connect failed")
            return 1
    except Exception as exc:
        print(f"[-] adapter connect failed: {exc}")
        return 1

    ap = AccessPoint(bssid=args.bssid.lower(), ssid=args.ssid, channel=args.channel)
    try:
        result = await asyncio.wait_for(
            fire(iface, ap, mode="cap", cap_declared=args.declared, wait=args.wait),
            timeout=args.wait + 25)
    except asyncio.TimeoutError:
        print("[-] probe timed out")
        return 1
    except Exception as exc:
        logging.exception("probe failed")
        print(f"[-] probe failed: {exc}")
        return 1
    finally:
        try:
            await iface.close()
        except Exception:
            pass

    print(f"[=] assoc: {result.assoc}  eap_id: {result.eap_id}  frames_sent: {result.frames_sent}")
    print(f"[=] reply: {result.reply}")

    if "FRAG_ACK" in result.reply:
        verdict = "FRAG_ACK — the vulnerable copy path answered; target is affected"
    elif "EAP-Failure" in result.reply or "Failure" in result.reply:
        if args.declared > 0x800:
            verdict = ("EAP-Failure — inconclusive. If this build caps the declared total "
                       "(Huawei SPC115 does), re-run with --declared 0x800")
        else:
            verdict = "EAP-Failure — reassembler rejected the frame; patched, or not wps_monitor"
    else:
        verdict = "no reply — WPS did not engage (disabled, no window, or daemon wedged)"
    print(f"[=] verdict: {verdict}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bssid")
    parser.add_argument("--ssid", default="")
    parser.add_argument("--channel", type=int, default=6)
    parser.add_argument("--card", default="")
    parser.add_argument("--declared", type=lambda s: int(s, 0), default=0xFFFF,
                        help="LF declared total. 0xFFFF for uncapped builds; 0x800 for "
                             "builds that reject anything larger (Huawei SPC115)")
    parser.add_argument("--wait", type=float, default=5.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
