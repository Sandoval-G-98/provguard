"""Drawerrr `injection_actions` adapter (works with --adapter and --command)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from provguard import check as _check  # noqa: E402


def check(event):
    """JSON string in -> JSON string out; dict in -> dict out."""
    if isinstance(event, str):
        return json.dumps(_check(json.loads(event)), ensure_ascii=False)
    return _check(event)
