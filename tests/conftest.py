"""Shared fixtures for the WPSplinter research tests.

The probes are scripts, not a package, so they import each other by bare name
(``from probe_captures import capture_path``). Putting ``probes/`` on
``sys.path`` here keeps the suite runnable from anywhere:

    python -m pytest tests -q                     # from the repo root
    uv run pytest ../wpsplinter/tests -q          # from the wifit3 checkout

The live-transport tests additionally need the ``wifit3`` package importable
(run them from the wifit3 checkout, or set ``PYTHONPATH`` to it).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PROBES = ROOT / "probes"

for path in (PROBES, ROOT):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


def pytest_collection_modifyitems(config, items):
    """Skip the Reader tests when the wifit3 checkout is not importable.

    ``probe_dump`` pulls in wifit3's transport layer. The model tests have no
    such dependency and must always run.
    """
    try:
        import wifit3  # noqa: F401
    except Exception:
        skip = pytest.mark.skip(reason="wifit3 checkout not on sys.path")
        for item in items:
            if "reader" in item.nodeid:
                item.add_marker(skip)
