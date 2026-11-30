#!/usr/bin/env python3
"""Capture-file naming for the WPSplinter probes.

Every acquisition capture lives in ``research/wpsplinter/captures/`` and carries
the target SSID, so a directory listing separates runs by network instead of
leaving ``ptr_8468cc18_<stamp>.bin`` ambiguous between 7EC1AB and 178FDF.

usage:
    from probe_captures import capture_path
    path = capture_path("ptr", ap.ssid, ptr, when=stamp)
"""
from __future__ import annotations

import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAPTURES_DIR = ROOT / "captures"
LOGS_DIR = ROOT / "logs"

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_ssid(ssid: str | None) -> str:
    """A filename-safe SSID fragment; never empty."""
    text = _UNSAFE.sub("_", (ssid or "").strip()).strip("._-")
    return text[:32] or "unknown"


def stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def capture_path(kind: str, ssid: str | None, address: int | None = None,
                 *, tag: str | None = None, when: str | None = None) -> Path:
    """Build (and create) the path for one capture.

    ``kind`` is ``ptr``, ``ctx``, ``range``, ``chain``, ``bss`` or ``dump``.
    ``address`` is the read target when there is one; ``tag`` carries a run
    index or other disambiguator; ``when`` lets one run share a timestamp.
    """
    parts = [kind, safe_ssid(ssid)]
    if address is not None:
        parts.append(f"{address:08x}")
    if tag:
        parts.append(_UNSAFE.sub("_", tag))
    parts.append(when or stamp())
    CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
    return CAPTURES_DIR / ("_".join(parts) + ".bin")


def sink(name: str, *, where: Path | None = None) -> Path:
    """Path for an ad-hoc output file (leak/read/hijack), directory created.

    Keeps probe output out of the source tree: everything lands in ``captures/``
    unless ``where`` says otherwise (``LOGS_DIR`` for text logs).
    """
    target = (where or CAPTURES_DIR) / name
    target.parent.mkdir(parents=True, exist_ok=True)
    return target
