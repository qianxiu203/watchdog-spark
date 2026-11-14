#!/usr/bin/env python3
"""Logging setup with a secret-scrubbing filter.

Every log record (stdout only -- the platform captures the app log) passes
through a filter that replaces any registered secret value with [REDACTED].
Secret values are also never intentionally formatted into messages; the filter
is defense in depth against accidental leakage (e.g. inside an exception).
"""

import logging
import sys
import threading


class SecretScrubber(logging.Filter):
    def __init__(self, secrets=()):
        super().__init__()
        self._lock = threading.Lock()
        # Only scrub values long enough to be meaningful.
        self._secrets = [(n, v) for n, v in secrets if v and len(v) >= 8]

    def register(self, name, value):
        if value and len(value) >= 8:
            with self._lock:
                self._secrets.append((name, value))

    def scrub(self, text):
        with self._lock:
            for _name, value in self._secrets:
                if value in text:
                    text = text.replace(value, "[REDACTED]")
        return text

    def filter(self, record):
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = self.scrub(message)
        if cleaned != message:
            record.msg = cleaned
            record.args = ()
        return True


def setup_logging(level="INFO", scrubber=None):
    root = logging.getLogger()
    root.setLevel(getattr(logging, level, logging.INFO))
    for h in list(root.handlers):
        root.removeHandler(h)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    if scrubber is not None:
        handler.addFilter(scrubber)
    root.addHandler(handler)
    if scrubber is not None:
        root.addFilter(scrubber)
    return scrubber
