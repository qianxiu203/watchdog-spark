#!/usr/bin/env python3
"""Telegram Bot API client (stdlib only).

Never logs or raises with the token in the message: URLs are never formatted
into error strings, and the global log scrubber redacts the token anyway.
"""

import json
import logging
import urllib.error
import urllib.request

TG_API_BASE = "https://api.telegram.org/bot"


class TgUnauthorized(Exception):
    """The token was rejected by Telegram (HTTP 401/403)."""


class TgError(Exception):
    """Transient Telegram API failure (network, 5xx, bad response)."""


def tg_call(token, method, payload=None, timeout=35):
    """Call a Telegram Bot API method. Returns parsed JSON or raises
    TgUnauthorized / TgError. Error strings contain method + status + a short
    body excerpt, never the token or URL."""
    url = TG_API_BASE + token + "/" + method
    data = json.dumps(payload or {}).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:200]
        if e.code in (401, 403):
            raise TgUnauthorized(f"{method}: HTTP {e.code} (token rejected)")
        raise TgError(f"{method}: HTTP {e.code}: {body}")
    except (urllib.error.URLError, OSError) as e:
        raise TgError(f"{method}: network error: {str(e)[:150]}") from e
    except ValueError as e:
        raise TgError(f"{method}: bad JSON response: {str(e)[:150]}") from e


def send_plain(token, chat_id, text, timeout=30):
    """sendMessage without parse_mode (used for fixed signal/alert texts,
    same as the reference signal-poller). Returns True on ok:true."""
    try:
        result = tg_call(token, "sendMessage",
                         {"chat_id": chat_id, "text": text}, timeout=timeout)
    except (TgError, TgUnauthorized) as e:
        logging.warning("TG sendMessage failed: %s", e)
        return False
    if not result.get("ok"):
        logging.warning("TG sendMessage returned ok=false")
        return False
    return True


def send_html(token, chat_id, text, timeout=35):
    """sendMessage with parse_mode=HTML (bot replies). Raises on failure."""
    result = tg_call(token, "sendMessage",
                     {"chat_id": chat_id, "text": text, "parse_mode": "HTML"},
                     timeout=timeout)
    if not result.get("ok"):
        raise TgError("sendMessage not ok")
    return result


def register_commands(token, commands, timeout=35):
    """setMyCommands at startup; failure is logged, never fatal."""
    try:
        result = tg_call(token, "setMyCommands", {"commands": commands},
                         timeout=timeout)
        if result.get("ok"):
            logging.info("Bot commands registered: %s",
                         ", ".join("/" + c["command"] for c in commands))
            return True
        logging.warning("setMyCommands not ok: %s", str(result)[:150])
        return False
    except (TgError, TgUnauthorized) as e:
        logging.warning("setMyCommands failed (bot continues): %s", e)
        return False


class BotState:
    """Shared, thread-safe bot health counters for GET /status."""

    def __init__(self):
        self._lock = __import__("threading").Lock()
        self.consecutive_errors = 0
        self.last_error = ""
        self.last_error_epoch = 0.0
        self.last_ok_epoch = 0.0
        self.started = False
        self.unauthorized = False

    def note_ok(self, now):
        with self._lock:
            self.consecutive_errors = 0
            self.last_error = ""
            self.unauthorized = False
            self.last_ok_epoch = now

    def note_error(self, message, now, unauthorized=False):
        with self._lock:
            self.consecutive_errors += 1
            self.last_error = message[:200]
            self.last_error_epoch = now
            self.unauthorized = unauthorized

    def snapshot(self):
        with self._lock:
            return {
                "consecutive_errors": self.consecutive_errors,
                "last_error": self.last_error,
                "unauthorized": self.unauthorized,
            }
