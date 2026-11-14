#!/usr/bin/env python3
"""HTTP server in the same process as the bot and scheduler.

Endpoints:
  GET  /health   always open; 200 {"ok": true, ...} while the process lives
                 (UPPcoder's HTTPS frontend + any uptime monitor can use it)
  GET  /status   operational detail; requires the X-Signal-Secret header
                 (the app is Public/Private on the stack page, but /status
                 stays secret-protected in both modes)
  POST /signal   VPS -> watchdog signal ingest; requires X-Signal-Secret;
                 body: host=<code>&level=warn|critical|test (form) or
                 JSON {"host": ..., "level": ...}; writes the same flag file
                 the old SSH forced-command path used
  GET  /         tiny text banner

Requests are logged without query strings. The shared secret is compared in
constant time and never logged.
"""

import hmac
import json
import logging
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 64 * 1024


class WatchdogHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg, components, app_started_epoch):
        self.cfg = cfg
        self.components = components  # dict: scheduler, bot_state, signals, features
        self.app_started_epoch = app_started_epoch
        super().__init__((cfg["host"], cfg["port"]), RequestHandler)


class RequestHandler(BaseHTTPRequestHandler):
    server_version = "watchdog-spark/" + "1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        # path only, never query strings (they could carry tokens one day)
        logging.info("%s - %s", self.address_string(), fmt % args)

    # -- helpers ------------------------------------------------------------
    def _reply_json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply_text(self, code, text):
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _secret_ok(self):
        provided = self.headers.get("X-Signal-Secret") or ""
        expected = self.server.cfg["signal_shared_secret"]
        return bool(provided) and hmac.compare_digest(provided, expected)

    # -- routes -------------------------------------------------------------
    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._reply_json(200, {
                "ok": True,
                "version": self.server.cfg["version"],
                "uptime_s": round(time.time() - self.server.app_started_epoch),
            })
        elif path == "/status":
            if not self._secret_ok():
                self._reply_json(403, {"error": "bad or missing X-Signal-Secret"})
                return
            self._reply_json(200, self._status_payload())
        elif path == "/":
            self._reply_text(200,
                             "watchdog-spark: GET /health, GET /status (secret header), "
                             "POST /signal (secret header)\n")
        else:
            self._reply_json(404, {"error": "not found"})

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if path != "/signal":
            self._reply_json(404, {"error": "not found"})
            return
        if not self._secret_ok():
            logging.warning("POST /signal rejected: bad or missing secret header")
            self._reply_json(403, {"error": "bad or missing X-Signal-Secret"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._reply_json(400, {"error": "bad Content-Length"})
            return
        if length > MAX_BODY_BYTES:
            self._reply_json(413, {"error": "body too large"})
            return
        raw = self.rfile.read(length) if length else b""
        params = {}
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                params = json.loads(raw.decode("utf-8")) or {}
            except (ValueError, UnicodeDecodeError):
                self._reply_json(400, {"error": "bad JSON body"})
                return
            if not isinstance(params, dict):
                self._reply_json(400, {"error": "JSON body must be an object"})
                return
        else:
            try:
                params = {k: v[0] for k, v in
                          urllib.parse.parse_qs(raw.decode("utf-8"),
                                                keep_blank_values=True).items()}
            except UnicodeDecodeError:
                self._reply_json(400, {"error": "bad body encoding"})
                return
        host = str(params.get("host") or "").strip()
        level = str(params.get("level") or "").strip()
        try:
            status = self.server.components["signals"].queue(host, level)
        except ValueError as e:
            logging.warning("POST /signal rejected: %s", e)
            self._reply_json(400, {"error": str(e),
                                   "hint": "host in "
                                           "cdt,ash01,ash02,tok01,tok02,sg01,sg02,rak01; "
                                           "level in warn,critical,test"})
            return
        pending = self.server.components["signals"].pending()
        logging.info("signal queued: host=%s level=%s status=%s pending=%d",
                     host, level, status, len(pending))
        self._reply_json(200, {"ok": True, "status": status,
                               "pending_signals": pending})

    def _status_payload(self):
        cfg = self.server.cfg
        comp = self.server.components
        sched = comp["scheduler"]
        signals = comp["signals"]
        bot = comp["bot_state"].snapshot()
        import time as _t
        return {
            "ok": True,
            "version": cfg["version"],
            "uptime_s": round(_t.time() - self.server.app_started_epoch),
            "features": comp["features"],
            "scheduler": sched.status() if sched else {"_tick_count": 0},
            "bot": bot,
            "pending_signals": signals.pending(),
        }
