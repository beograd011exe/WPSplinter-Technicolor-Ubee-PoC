#!/usr/bin/env python3
"""Run wifit3's WPS implementation fingerprint plus the WPS M1 identity probe.

Usage, from the wifit3 checkout:
    uv run python ../research/wpsplinter/probe_identity.py 0c:b9:37:xx:xx:xx --ssid 178FDF --channel 6
"""
from __future__ import annotations

import argparse
import asyncio
import logging

from wifit3.campaigns.probe import probe_ap
from wifit3.campaigns.probe.broadcom_wps import probe_wps_implementation
from wifit3.device.manager import wlan_ifaces
from wifit3.models import AccessPoint, IdKey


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

    try:
        if not await iface.connect():
            print("[-] adapter connect failed")
            return 1
    except Exception as exc:
        print(f"[-] adapter connect failed: {exc}")
        return 1

    ap = AccessPoint(bssid=args.bssid.lower(), ssid=args.ssid, channel=args.channel,
                     wps=True)
    try:
        implementation = await asyncio.wait_for(
            probe_wps_implementation(iface, ap), timeout=args.timeout)
        print(f"[=] WPS implementation: {implementation.name}")

        result = await asyncio.wait_for(probe_ap(iface, ap), timeout=args.timeout)
        print(f"[=] identity probe: ok={result.ok}  detail={result.detail or '-'}")
        if result.vendor or result.model:
            print(f"[=] probe result : vendor={result.vendor!r} model={result.model!r}")

        print("[=] WSC M1 identity attributes:")
        found = False
        for key in IdKey:
            value, source = ap.identity.get(key)
            if value:
                found = True
                print(f"    {key.name:<14} {value}  [{source.label if source else '?'}]")
        if not found:
            print("    (none)")
        print(f"[=] summary: {ap.identity.summary or '(none)'}")
    except asyncio.TimeoutError:
        print("[-] identity probe timed out")
        return 1
    except Exception as exc:
        logging.exception("identity probe failed")
        print(f"[-] identity probe failed: {exc}")
        return 1
    finally:
        try:
            await iface.close()
        except Exception:
            pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bssid")
    parser.add_argument("--ssid", default="")
    parser.add_argument("--channel", type=int, default=6)
    parser.add_argument("--card", default="")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
