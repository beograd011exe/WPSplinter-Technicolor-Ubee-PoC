# probes

Thirty-four scripts. Six are library-ish (builders, carriers, models, tooling);
the rest are `probe_*` command-line probes that talk to a live access point.

## How to run one

Run **from the wifit3 checkout** so its venv, driver and `wifit3` package
resolve. The scripts put their own directory on `sys.path`, so sibling imports
work regardless of your cwd:

```bash
cd /path/to/wifit3
uv run python /path/to/wpsplinter/probes/probe_scan.py --ssid <ssid>
uv run python /path/to/wpsplinter/probes/probe_identity.py <bssid> --ssid <ssid> --channel <ch>
```

Argument order is `<bssid>` first, then `--ssid` / `--channel`. Order of
*operations* matters more than order of arguments — see `docs/WPSPLINTER.md` §8.
Running a dirty probe before a read costs a reboot.

Output lands outside the source tree:

| Kind | Destination |
|---|---|
| captures (`ptr_*`, `ctx_*`, `chain_*`, `dump_*`, `read_*`, `leak-*`, `grind_page_*`) | `../captures/` |
| text logs (`grind.log`, `hijack_*.txt`) | `../logs/` |

Both are `.gitignore`d — they contain raw target memory.

## Core / offline

| File | What it does |
|---|---|
| `ap_eap_model.py` | Offline state machine of `ap_eap_sm`: ids, FACK ordering, completion, re-arm. Where state bugs are found before they cost a radio session. |
| `wpsplinter.py` | Frame builder. `build` / `pcap` subcommands, 7 chain kinds. No session state. |
| `wifit3_wpsplinter.py` | Live carrier: `fire(mode=cap\|write\|leak\|arm)`, association, forged MAC, fragment chain with id-following and retry-on-drop. |
| `spc115_carrier.py` | SPC115-specific carrier (ARM LE), including `frag1()` command placement. |
| `ps_extract.py` | Broadcom ProgramStore extractor for `.p7b`: header, LZMA properties, optional UBI carve. |
| `probe_captures.py` | Capture naming — `<kind>_<SSID>_<addr>_<stamp>.bin` — plus `sink()` for ad-hoc output. |
| `probe_health.py` | Liveness classifier used by the crash/hunt probes: positive control + recovery poll → `healthy` / `missed` / `recovered` / `unresponsive`. |

## Discovery (read-only)

| File | What it does |
|---|---|
| `probe_scan.py` | Passive beacon sweep by SSID: BSSID, DS channel, RSN/WPA IEs, WPS version/state/UUID, RSSI. Handles zero-length channel IEs. |
| `probe_identity.py` | WPS implementation fingerprint + M1 identity probe. |
| `probe_m1_raw.py` | Dumps every M1 TLV: manufacturer, model, serial, UUID, config methods. |
| `probe_sniff.py` | Finds the forged MAC occupying the daemon's single STA slot by sniffing retransmits. |

## State measurement

| File | What it does |
|---|---|
| `probe_cap.py` | Affectedness test (12-byte `MF\|LF`, `--declared 0xFFFF`). **Dirty — run once.** |
| `probe_state.py` | Read-only classification: `EAP-Failure` ⇒ `total_bytes_to_recv == 0` (clean); `FRAG_ACK` ⇒ stale nonzero. |
| `probe_reset.py` | Completes the reassembly to zero the totals. `--unwedge N` drains `frag_size` below the threshold first. |
| `probe_ids.py` | Maps the daemon's id / retransmission behaviour with labelled probes. Source of the measured id rule. |

## Read / write / dump

| File | What it does |
|---|---|
| `probe_read.py` | One arbitrary read: `--target`, `--length`. Needs clean state. |
| `probe_dump.py` | Multi-read walker, 1024 B per read, one session per chunk. `--frags`, `--start`, `--mcdev`, `--offset`, `--debug`. The workhorse. |
| `probe_chain.py` | Chained reads in one session using the M1-shaped completion. `--pages`, `--pointers`, `--mcdev`. |
| `probe_bss_scan.py` | Window walker + PIN/PSK/STA-PIN classifier, `--mcdev` resolve, 96-byte chunk overlap. |
| `probe_grind.py` | Long-running context walk with recovery-aware pacing (`--minutes`). |
| `probe_write.py` | Field writes: `--write 0x838=xxxxxxxx`, `--mf` for the fragmented form. |
| `probe_stage2.py` | Calibration: places `next_frag_to_send` + `frag_size` in one 8-byte copy. |
| `probe_calibrate.py` | Partial-overwrite infoleak: bump `next_frag_to_send`'s low byte, then FACK the AP into sending its own state back. |

## Exec / crash / recovery

| File | What it does |
|---|---|
| `probe_hijack.py` | Places a pointer (or staged shellcode) on `send_data`. `--trigger-sweep` fires a spread of ids plus a re-association when the FACK path did not run the pointer. |
| `probe_hunt.py` | Fresh MAC → assoc → `WSC_START` → reset + hijack + readback in one breath. `--min-interval` enforces pacing; `--trigger-sweep` sweeps ids and re-associates before the health gate. |
| `probe_crash.py` | Points `send_data` at a poison address, classifies the outcome with `probe_health`. Needs `WSC_START`. |
| `probe_iecrash.py` | Malformed association IEs — crashes at the WLAN layer, before EAP. Works while WPS rejects class-2 frames. |
| `probe_malformed.py` | Malformed EAPOL length fields against `eapd` / `wps_monitor`. No session needed. |
| `probe_fack_leak.py` | If the daemon is already stuck fragmenting with a calibrated pointer, a bare FACK leaks. |
| `probe_recover.py` | Blind recovery when `send_data` points at the stub: wrong-id final fragment → SUCCESS → zero → deauth → fresh slot. |
| `probe_resend.py` | Reads **without writing** the target: hijack `last_sent`, make the daemon resend it. Avoids the 32-byte header write at `target-32`. |
| `probe_wsc_type.py` | Tests whether an out-of-sequence WSC message type is silently ignored. |
| `probe_spc115.py` | SPC115 driver: `--mode cap\|write\|arm\|leak`, `--cmd` for the exec path. |

## Verification

| File | What it does |
|---|---|
| `verify_psk.py` | Live passphrase check: M1 → M2 MIC'd from the candidate → M3 means correct. Headless `VerifyPskCampaign`. |
