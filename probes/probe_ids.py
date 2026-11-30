#!/usr/bin/env python3
"""Map the daemon's EAP id / retransmission behavior with one labelled probe.

Theory from ap_eap_sm.c is not enough: sta_retrans() ignores a fragment whose
id == eap_id-1 and accepts anything else while reassembling, and the FACK id is
stamped after `eap_id++`. This probe sends a known sequence and prints every
event with a timestamp and the id we sent, so the rule comes from the wire.

  step 1  12B MF   at id S          expect FACK S+1
  step 2  12B last at id <fack>     expect silence (reassembly completes)
  step 3  12B MF   at id <fack>     does a repeat of the last id get FACKed?
  step 4  12B MF   at id <fack>+1   does a bumped id get FACKed?
  step 5  FACK     at the current id what does a bare FACK do to the open reassembly?

usage:
  uv run python ..\\research\\wpsplinter\\probe_ids.py 0c:b9:37:xx:xx:xx --ssid 178FDF --channel 6
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from wifit3_wpsplinter import _wsc  # noqa: E402

from wifit3.campaigns.auth_assoc import Association, WlanTransport, build_client_leaving  # noqa: E402
from wifit3.campaigns.probe.broadcom_wps import enter_wps, next_event  # noqa: E402
from wifit3.dot11 import str_to_mac  # noqa: E402
from wifit3.dot11.wsc import messages as M  # noqa: E402
from wifit3.dot11.wsc.assoc_ie import WPS_REQ_REGISTRAR, wps_assoc_ie  # noqa: E402
from wifit3.device.manager import wlan_ifaces  # noqa: E402
from wifit3.models import AccessPoint  # noqa: E402


def fmt(ev) -> str:
    if ev is None:
        return "silence"
    if getattr(ev, "leave_frame", 0):
        return f"LEAVE frame=0x{ev.leave_frame:02x} reason={ev.leave_reason}"
    e = ev.eap
    if e is None:
        return "empty"
    return (f"code={e.eap_code} id={e.eap_id} op=0x{e.wsc_opcode:02x} "
            f"attrs={len(e.raw_wsc_attrs)}")


async def collect(transport, seconds: float, label: str) -> list:
    out = []
    deadline = time.monotonic() + seconds
    while (rem := deadline - time.monotonic()) > 0:
        ev = await next_event(transport, min(0.4, rem))
        if ev is None:
            continue
        out.append(ev)
        print(f"    [{label}] t+{seconds - (deadline - time.monotonic()):.2f}  {fmt(ev)}")
    if not out:
        print(f"    [{label}] silence")
    return out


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
    transport = WlanTransport(iface, bssid, our_mac)
    assoc = Association(iface, ap.bssid, ap.ssid or "", ap.channel, our_mac=our_mac,
                        assoc_trailer_ies=wps_assoc_ie(WPS_REQ_REGISTRAR, False),
                        auth_timeout=0.6, assoc_timeout=0.8)
    assoc.start()
    transport.start()

    async def send(payload: bytes) -> None:
        # Log the EAP header of every frame we put on the air. Without this a
        # silent failure is indistinguishable from a frame the daemon rejected.
        if len(payload) > 6:
            print(f"    >> id={payload[5]} code=0x{payload[4]:02x} len={len(payload)}")
        await transport.send_no_wait(M.build_data_frame(bssid, our_mac, bssid, payload))

    try:
        if not await assoc.associate(attempts=3):
            print(f"[-] assoc failed: {assoc.fail_reason}")
            return 1
        ident, start, early = await enter_wps(transport, send)
        print(f"[*] identity={ident} wsc_start={start} early={early}")
        if start is None:
            return 1
        cur = start
        print(f"[*] step 1: 12B MF at id {cur}")
        await send(_wsc(cur, b"\x00" * 12, declared=0xFFFF, mf=True))
        evs = await collect(transport, 3.0, "s1")
        fack = next((e.eap.eap_id for e in evs
                     if e.eap and e.eap.eap_code == M.EAP_REQUEST
                     and e.eap.wsc_opcode == M.WSC_FRAG_ACK), None)
        print(f"[*] fack id = {fack}")
        if fack is None:
            return 1

        print(f"[*] step 2: 12B last (no MF) at id {fack}")
        await send(_wsc(fack, b"\x00" * 12, mf=False))
        await collect(transport, 3.0, "s2")

        print(f"[*] step 3: 12B MF at id {fack} again (repeat of last id)")
        await send(_wsc(fack, b"\x00" * 12, declared=0xFFFF, mf=True))
        evs = await collect(transport, 3.0, "s3")
        fack3 = next((e.eap.eap_id for e in evs
                      if e.eap and e.eap.eap_code == M.EAP_REQUEST
                      and e.eap.wsc_opcode == M.WSC_FRAG_ACK), None)
        print(f"[*] fack id = {fack3}")

        print(f"[*] step 4: 12B MF at id {(fack + 1) & 0xFF} (bumped)")
        await send(_wsc((fack + 1) & 0xFF, b"\x00" * 12, declared=0xFFFF, mf=True))
        evs = await collect(transport, 3.0, "s4")
        fack4 = next((e.eap.eap_id for e in evs
                      if e.eap and e.eap.eap_code == M.EAP_REQUEST
                      and e.eap.wsc_opcode == M.WSC_FRAG_ACK), None)
        print(f"[*] fack id = {fack4}")

        if fack4 is None:
            print("[*] step 5 skipped: step 4 produced no FACK")
            return 0
        # fack4 is the daemon's current eap_id. The old step 5 used fack+1,
        # which is eap_id-1 here and is dropped by sta_retrans before the
        # FRAGMENTING branch can see it.
        print(f"[*] step 5: bare FACK at current id {fack4} (completes the reassembly)")
        await send(_wsc(fack4, b"", opcode=M.WSC_FRAG_ACK))
        await collect(transport, 3.0, "s5")
        return 0
    finally:
        try:
            await iface.send_no_wait(build_client_leaving(bssid, our_mac))
        finally:
            transport.stop()
            assoc.stop()
            try:
                await iface.clear_fake_mac()
            except Exception:
                pass
            try:
                await iface.close()
            except Exception:
                pass


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("bssid")
    p.add_argument("--ssid", default="")
    p.add_argument("--channel", type=int, default=6)
    p.add_argument("--mac", default="")
    args = p.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
