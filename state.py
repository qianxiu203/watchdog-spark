#!/usr/bin/env python3
"""Small JSON state-file helpers (atomic write, no secrets stored)."""

import json
import os
from pathlib import Path


def load_state(path, default=None):
    path = Path(path)
    if not path.exists():
        return dict(default) if default else {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        # Corrupt state behaves like missing state; a fresh file is written on
        # the next save. Watchdog logic is idempotent, so this is safe.
        return dict(default) if default else {}


def save_state(path, state):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
