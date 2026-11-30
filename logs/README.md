# logs — **local only, not published**

Console output from live probe runs. `.gitignore`d for the same reason as
`captures/`: the hexdumps quote target memory and several include plaintext
passphrases.

## Contents

| Prefix | What it records |
|---|---|
| `mcdev_<SSID>_*` | `mc_dev` context resolution — the walk that turns a pointer into the struct base. Contains the STR/PIN/PSK classifier output. |
| `crash_*`, `after_crash_*` | Crash classification and the liveness poll afterwards (`probe_crash.py` + `probe_health.py`). |
| `assoc_*` | Association debug for a target that would not accept class-2 frames. |
| `range_*` | Window scans, mirrored from `captures/`. |
| `grind.log` | Append-only log from `probe_grind.py`, one line per read, with pacing. |
| `hijack_*.txt` | One line per hijack attempt: placed pointer, observed reply, verdict. |

## Reading them

The useful signal is the **timing between lines**, not the payload. A gap over
~5 s means the daemon dropped the frame and the next read is wasted; that is how
the pacing rules in `docs/WPSPLINTER.md` §8 were derived. `probe_health.py`
classifies the same evidence mechanically.

## Notes

- `tizen-*.log` are unrelated leftovers from a different tool and are ignored by
  name — safe to delete.
- Timestamps are local time; the filename stamp is authoritative.
