# Documentation index

Eight write-ups, produced over five days, in the order the work actually
happened. They contradict each other in places — this file says which one wins.

**Read `WPSPLINTER.md` unless you have a specific reason not to.** It is the only
document kept current; everything else is a snapshot of the day it was written.

> **Paths.** These documents were written before the tree was reorganised. Where
> a doc says `probe_dump.py`, read `probes/probe_dump.py`; `captures/`, `tests/`,
> `logs/` and `reference/` are unchanged. The prose was deliberately left
> as-is so the record stays intact — translate on read.

> **Pseudonyms.** Target networks whose SSIDs were human-readable names appear as
> `unit-a`, `unit-b` and `unit-c`. The two units with random default SSIDs
> (`178FDF`, `7EC1AB`) keep their names. All BSSIDs are shown as **OUI only** —
> the device-specific octets are masked. Capture filenames quoted in the text
> follow the pseudonyms, so they do not match the files on disk one-to-one; the
> capture directory is local-only in any case.

---

## Authoritative by topic

| Topic | Trust this |
|---|---|
| The vulnerability, offsets, primitives, frame layout | `WPSPLINTER.md` §2–§5 |
| Per-target state, what is proven on which unit | `WPSPLINTER.md` §6 |
| Probe inventory and what each script does | `probes/README.md`, `WPSPLINTER.md` §7 |
| Operating order for a live target | `WPSPLINTER.md` §8 |
| Failures, lessons, bugs already fixed | `WPSPLINTER.md` §9–§10 |
| `unit-a` end-to-end: recovery ladder, reset fix, PSK capture, open limits | `RUNBOOK-cga2121e-r5714.md` |
| Firmware container, image map, WPS code addresses (r5714) | `CGA2121E_r5714.md` |
| SPC115 / HG8245Q carrier facts | `SPC115_CARRIER.md` |
| Honest list of what is *not* fixed | `RUNBOOK-cga2121e-r5714.md` §20 |

## Superseded

Read the successor; the predecessor is only useful for reasoning history.

| Document | Superseded by | What died |
|---|---|---|
| `HANDOFF.md` (2026-11-09, undated filename) | `HANDOFF-2026-11-09.md` | The entire `0x854` state. Explicitly retired, file left untouched. |
| `HANDOFF-2026-11-09.md` | `HANDOFF-2026-11-10.md` | Its "current state" and "next action" sections only; the analysis stands. |
| `HANDOFF-2026-11-10.md` | `FINDINGS-2026-11-10.md` | Its "current state" sections. |
| `FINDINGS-2026-11-10.md` | `WPSPLINTER.md` + `RUNBOOK-cga2121e-r5714.md` | Its live-state claims; the §7 unlock write-up is still the best account of that day. |

## Historical — evidence trail

Still worth reading, and worth reading *as history*:

- `FINDINGS-2026-11-10.md` — the day the read primitive came back. Contains the
  three `probe_dump.Reader` defects and why the test suite had been pinning the
  bug in place. Best single example in the repo of a model that was confidently
  wrong.
- `HANDOFF-2026-11-09.md` — the offline-model pass: `ap_eap_model.py`, the first
  durable suite, the resend redesign blocked on missing evidence.
- `HANDOFF.md` — the original target worksheet. Kept because the target-fact
  tables are still accurate even though the exploit state is not.

---

## ⚠️ Known-wrong claims

These appear in older documents and were later measured false. If you are
reading a doc cold, this table is the fastest way not to lose a day.

| Claim | Where it appears | The measured truth |
|---|---|---|
| "PSK not captured / the WPS PSK path is unproven" | early `WPSPLINTER.md` TL;DR | **3 of 6 targets yielded a PSK, all three via the exploit.** `178FDF` and `7EC1AB` (2026-11-10) were verified by joining with a profile built from the recovered key; `unit-a` (2026-11-13) by a live M1/M2/M3 exchange. See `WPSPLINTER.md` §6.6, §6.9. |
| "The two PSKs came from host profile exports — no read, no write, no FACK produced these" | `WPSPLINTER.md` §6.6 as written 2026-11-12, and `RUNBOOK-cga2121e-r5714.md` §16 | **False.** All three passphrases were read out of the AP's memory by the exploit. The `.xml` profiles are *verification artifacts*: authored with the recovered passphrase and imported with `netsh wlan add profile`, then the station was told to join. A successful association proves the key; it does not source it. Corrected 2026-11-30. |
| "The read primitive is offline-verified only" | `HANDOFF-2026-11-09.md` | Live again on 2026-11-10 after three `Reader` bugs were fixed. The blocker was our model, not the target. |
| "The reset-after-read wall is unsolved" | `HANDOFF-2026-11-09.md`, early runbook sections | Solved live: the compact read leaves `total_received = 0x800`, one empty non-MF fragment completes a 2034-byte M1-shaped message, reads chain inside one session. `FINDINGS-2026-11-10.md` §TL;DR. |
| "`unit-b` failures are target-side" | mid-runbook reasoning | Two of them were probe bookkeeping bugs. `RUNBOOK-cga2121e-r5714.md` §18 walks the correction. One genuine target-side limit remains. |
| "Suite: 159 passed" | `WPSPLINTER.md` header, 2026-11-12 | Measured **170 passed** on 2026-11-30 with the wifit3 checkout and pyusb on the path. The header figure is a stale run, not a regression. |
| "`clean-blind` is safe to read after" | probe defaults | Wrong assumption, since fixed in the model. `RUNBOOK-cga2121e-r5714.md` §20.1–20.5 list every instance and which are still open. |

## What is *not* solved

Do not read a ✅ in `WPSPLINTER.md` §6 and conclude the target is owned:

- The **WPS PIN was never extracted** on any unit. The read primitive reaches the
  store; the record was not located.
- **No shell on CGA2121E r5714** — no `/bin/sh` in the code region, no xref.
  SPC115 is the only build with an exec path.
- **Pacing limit:** roughly four reads then `EAP-Failure` on some builds.
  `RUNBOOK-cga2121e-r5714.md` §20.7 states the honest position.
