# captures — **local only, not published**

Raw acquisitions from live access points. This directory is `.gitignore`d: the
files are memory images of third-party hardware and several contain plaintext
WPA passphrases in clear. They stay on the machine that captured them.

## Naming

```
<kind>_<SSID>_<address>_<stamp>.bin
```

`kind` is one of `ptr`, `ctx`, `range`, `chain`, `bss`, `dump`, `read`, `resend`,
`leak`, `grind_page`. `address` is the read target when there is one. The SSID is
part of the name so a listing separates runs by network instead of leaving
`ptr_8468cc18_<stamp>.bin` ambiguous between targets. Built by
`probes/probe_captures.py` — the same module that creates the file.

## Layout

| Path | Contents |
|---|---|
| `*.bin` (44) | Acquisitions in the current naming scheme, 2026-11-10 onward |
| `legacy/` (55) | Pre-convention files: `dump_*`, `ctx_*`, `chain_*`, `leak-*`, `read_*`, plus `arm.bin` / `arm.pcap` (SPC115 ARM payload) |
| `web/` (8) | Router web-UI snapshots — `ap_*.html`, `probe_UbeeConfiguration.asp`, `ap_gateway.bin`. Used for the WPS admin-page PIN route |

## What is in them

- **`ptr_*`** — 4 bytes read through a hijacked `next_frag_to_send`, used to walk
  pointers out of the `mc_dev` context.
- **`ctx_*` / `range_*`** — context windows, 1–18 KB.
- **`dump_*`** — 1024-byte chunks from `probe_dump.py`.
- **`chain_*`** — multi-read chains inside a single session.
- **`bss_*`** — BSS-window scans around candidate PIN/PSK records.
- **`leak-*`** — partial-overwrite infoleaks from `probe_calibrate.py`.

Sizes are small (64 B – 18 KB) because the daemon allows roughly four reads
before `EAP-Failure`; nothing here is a full memory dump.

## Reproducing

Point a probe at your own target. The probes write here automatically via
`probe_captures.capture_path()` and `sink()` — no `--out` flag, no cwd games.
Expect the directory to fill on the first run.
