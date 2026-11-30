#!/usr/bin/env python3
"""Dump every WSC M1 TLV from the target (manufacturer/model/serial/UUID/config)."""
from __future__ import annotations

import argparse
import asyncio
import logging

from wifit3.campaigns.auth_assoc import Association, WlanTransport, build_client_leaving
from wifit3.campaigns.probe.wps_m1 import _trigger_m1
from wifit3.device.manager import wlan_ifaces
from wifit3.dot11 import str_to_mac
from wifit3.dot11.wsc import messages as M
from wifit3.dot11.wsc.assoc_ie import WPS_REQ_REGISTRAR, wps_assoc_ie
from wifit3.models import AccessPoint

_TEXT_ATTRS = {
    M.ATTR_MANUFACTURER: "manufacturer",
    M.ATTR_MODEL_NAME: "model_name",
    M.ATTR_MODEL_NUMBER: "model_number",
    M.ATTR_DEV_NAME: "device_name",
    M.ATTR_SERIAL_NUMBER: "serial_number",
    M.ATTR_SSID: "ssid",
}
_HEX_ATTRS = {
    M.ATTR_VERSION: "version",
    M.ATTR_OS_VERSION: "os_version",
    M.ATTR_CONFIG_METHODS: "config_methods",
    M.ATTR_DEV_PASSWORD_ID: "device_password_id",
    M.ATTR_RF_BANDS: "rf_bands",
    M.ATTR_PRIMARY_DEV_TYPE: "primary_device_type",
    M.ATTR_AP_SETUP_LOCKED: "ap_setup_locked",
    M.ATTR_SELECTED_REGISTRAR: "selected_registrar",
}


def show(attrs: dict[int, bytes]) -> None:
    for attr, value in sorted(attrs.items()):
        if attr in _TEXT_ATTRS:
            text = value.rstrip(b"\x00").decode("utf-8", "backslashreplace")
            print(f"  0x{attr:04x} {_TEXT_ATTRS[attr]:<18} {text!r}  [{value.hex()}]")
        elif attr in _HEX_ATTRS:
            print(f"  0x{attr:04x} {_HEX_ATTRS[attr]:<18} {value.hex()}")
        else:
            print(f"  0x{attr:04x} {'?':<18} {value.hex()}")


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

    print(f"[*] adapter: {iface.name} ({iface.description})")
    print(f"[*] target : {args.bssid}  ssid={args.ssid!r}  ch={args.channel}")
    try:
        if not await iface.connect():
            print("[-] adapter connect failed")
            return 1
    except Exception as exc:
        print(f"[-] adapter connect failed: {exc}")
        return 1

    ap = AccessPoint(bssid=args.bssid.lower(), ssid=args.ssid, channel=args.channel, wps=True)
    bssid = str_to_mac(ap.bssid)
    await iface.set_channel(ap.channel)
    fake_mac = await iface.set_fake_mac(None, bssid)
    if fake_mac is None:
        print("[-] adapter cannot active-monitor")
        return 1
    our_mac = str_to_mac(fake_mac)

    assoc = Association(iface, ap.bssid, ap.ssid or "", ap.channel, our_mac=our_mac,
                        assoc_trailer_ies=wps_assoc_ie(WPS_REQ_REGISTRAR, False),
                        auth_timeout=0.6, assoc_timeout=0.8)
    transport = WlanTransport(iface, bssid, our_mac)
    assoc.start()
    transport.start()
    try:
        if not await assoc.associate(attempts=2):
            print(f"[-] assoc failed: {assoc.fail_reason}")
            return 1
        attrs = await asyncio.wait_for(_trigger_m1(transport, bssid, our_mac),
                                       timeout=args.timeout)
        if not attrs:
            print("[-] no WPS M1 response")
            return 1
        print("[=] WSC M1 TLVs:")
        show(attrs)
    except asyncio.TimeoutError:
        print("[-] M1 timed out")
        return 1
    except Exception as exc:
        logging.exception("M1 probe failed")
        print(f"[-] M1 probe failed: {exc}")
        return 1
    finally:
        try:
            await iface.send_no_wait(build_client_leaving(bssid, our_mac))
        finally:
            transport.stop()
            assoc.stop()
            await iface.clear_fake_mac()
            await iface.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bssid")
    parser.add_argument("--ssid", default="")
    parser.add_argument("--channel", type=int, default=6)
    parser.add_argument("--card", default="")
    parser.add_argument("--timeout", type=float, default=8.0)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
