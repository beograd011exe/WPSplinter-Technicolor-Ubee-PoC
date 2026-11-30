# reference

Source material. Nothing here is executed by the tests — this is what the
offsets, addresses and protocol layouts in `docs/` are derived from.

## `firmware/` — Broadcom reference source (26 files)

The GPL source shipped in the vendor firmware images. This is the ground truth
for every struct offset in the repository.

| File | Why it matters |
|---|---|
| `ap_eap_sm.c` | 1190 lines, Broadcom `ap_eap_sm.c 279189`. Contains the vulnerable `ap_eap_sm_process_frag()` at line 694, the `FRAGMENTING` gate at 855, the id rules at 527. |
| `ap_eap_sm.h` | 84 lines — the `apEapState` struct. Every `+0x8xx` offset comes from here. |
| `wps_ap.c`, `wps_eap.c`, `wps_monitor.c` | The WPS enrollee/registrar state machines and the daemon that owns the socket. |
| `wps_linux_osl.c`, `wps_osl.h`, `wps_wl.h` | OS abstraction and driver shims. |
| `proto_wps.h`, `proto_eap.h`, `proto_eapol.h`, `eap_defs.h` | Wire layouts: TLV ids, EAP codes, EAPOL header. |
| `x_*.h`, `h_wps*.h`, `bcmparams.h`, `sec_ipc.h` | Declarations and build config. `ap_eap_defs.h` is **empty** in this copy — expected, not a packaging mistake. |

Offsets in this source are identical across the builds that were tested; only
the load base differs per firmware.

## `papers/`

| File | What |
|---|---|
| `cga2121-datasheet.pdf` | Vendor datasheet for the target SoC family. |
| `hexacon.pdf` / `hexacon.txt` | Third-party conference paper — "Exploiting Broadcom WiFi on eCos". Prior art that pointed at this code path. Text extract included for grepping. |

Both are **third-party material, not covered by this repository's licence.**
Included as reference; remove them if you are redistributing under stricter terms.

## `poc/repro.c`

Minimal C reproduction of the WLAN-layer crash from malformed association IEs —
the `probe_iecrash.py` path in C form. Compiled binaries were not kept.

## `trees/`

`qk_tree.json` and `wifit3_tree.json` — directory listings captured from the
upstream checkouts, used to locate modules before the transport was vendored.

## `wifit3-snapshot/` — not importable

A partial, unmaintained copy of five upstream modules (`auth_assoc`,
`broadcom_wps`, `eap`, `eapol`, `enrollee`) kept only for diffing against the
current `wifit3` checkout. It has no `__init__.py` and is deliberately outside
the import path — the live probes import the real package. Do not run it.
