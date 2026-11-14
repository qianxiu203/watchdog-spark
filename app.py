#!/usr/bin/env python3
"""UPPcoder Spark watchdog app -- one process, three roles.

  HTTP server   /health (open), /status (secret), POST /signal (secret)
  scheduler     OCI checks every 30 min (staggered), signal poller every 5 min,
                monthly-1st restarts -- all wall-clock anchored
  telegram bot  long polling in its own thread

UPPcoder starts this as `python app.py` (Flask-stack convention; the app is
pure stdlib) and expects it listening on HOST/PORT (default 127.0.0.1:8000).
Secrets come only from environment variables or an app-root .env (0600, never
committed); a missing required secret refuses startup with a clear error.
"""

import argparse
import logging
import os
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import config  # noqa: E402
import logutil  # noqa: E402


def _fail_config(errors):
    print("watchdog-spark refuses to start:\n" + errors, file=sys.stderr)
    return 2


def main():
    parser = argparse.ArgumentParser(description="watchdog-spark (UPPcoder Spark)")
    parser.add_argument("--check-env", action="store_true",
                        help="validate env/.env config and exit without starting")
    parser.add_argument("--self-test", action="store_true",
                        help="run offline unit checks (no secrets, no network)")
    args = parser.parse_args()

    app_root = str(Path(__file__).resolve().parent)

    if args.self_test:
        import selftest
        return selftest.run()

    dotenv_loaded = []
    try:
        dotenv_loaded = config.load_dotenv(app_root)
    except config.ConfigError as e:
        return _fail_config(str(e))

    try:
        cfg = config.build()
    except config.ConfigError as e:
        return _fail_config(str(e))

    scrubber = logutil.SecretScrubber(cfg["secrets"])
    logutil.setup_logging(cfg["log_level"], scrubber)

    if dotenv_loaded:
        logging.info("loaded %d vars from .env: %s", len(dotenv_loaded),
                     ", ".join(dotenv_loaded))

    if args.check_env:
        # Summary only -- never values.
        logging.info("config OK (check-env): host=%s port=%d data_dir=%s",
                     cfg["host"], cfg["port"], cfg["data_dir"])
        logging.info("config OK: OCI accounts enabled=%s",
                     sorted(cfg["oci_accounts"]) or "none")
        logging.info("config OK: aliyun=%s vnstat_key=%s",
                     "enabled" if cfg["aliyun"]["enabled"] else "disabled",
                     "set" if cfg["vnstat_ssh_key_pem"] else "not set")
        return 0

    # ---- data dirs --------------------------------------------------------
    paths = config.data_paths(cfg)
    import state as state_store
    import signals as signals_mod
    import vnstat as vnstat_mod
    import oci as oci_mod
    import watchdog
    import scheduler as scheduler_mod
    import server as server_mod
    import tg as tg_client
    import bot as bot_mod

    try:
        for p in paths.values():
            p.mkdir(parents=True, exist_ok=True)
        probe = paths["root"] / ".write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError as e:
        return _fail_config(f"data dir {cfg['data_dir']} is not writable: {e}")

    # ---- vnstat key materialization ---------------------------------------
    vnstat_keys = vnstat_mod.VnstatKeys(paths["keys"])
    vnstat_ready = False
    if cfg["vnstat_ssh_key_pem"]:
        if not cfg["ssh_available"]:
            logging.warning("ssh client not found in PATH; /vnstat disabled "
                            "(vnstat key is set)")
        else:
            try:
                vnstat_keys.materialize(cfg["vnstat_ssh_key_pem"])
                vnstat_ready = True
            except OSError as e:
                logging.warning("vnstat key materialization failed: %s; "
                                "/vnstat disabled", str(e)[:150])
    else:
        logging.warning("VNSTAT_SSH_KEY not set: /vnstat will reply with an "
                        "error (signals, alerts and scheduler still work)")

    # ---- OCI clients (per enabled account; signer decides availability) ----
    oci_clients = {}
    for acct_key, acct in cfg["oci_accounts"].items():
        try:
            oci_clients[acct_key] = oci_mod.OciClient(acct, paths["keys"])
        except oci_mod.OciUnavailable as e:
            logging.error("OCI checks disabled for account '%s': %s",
                          acct_key, e)
        except Exception as e:
            logging.error("OCI client init failed for account '%s': %s "
                          "(account disabled)", acct_key, str(e)[:200])
    for acct_key in cfg["oci_accounts"]:
        if acct_key not in oci_clients:
            logging.error("OCI account '%s' disabled: no usable signing backend",
                          acct_key)
    if not cfg["oci_accounts"]:
        logging.warning("No OCI accounts configured: usage checks and monthly "
                        "restarts are disabled (signals/bot still work)")

    # ---- components --------------------------------------------------------
    signal_store = signals_mod.SignalStore(paths["signals"])
    signal_store.ensure_dir()
    bot_state = tg_client.BotState()
    bot = bot_mod.Bot(cfg, vnstat_keys, vnstat_ready)
    sched = scheduler_mod.Scheduler(
        cfg, paths, oci_clients, signal_store,
        paths["state"] / "scheduler.json")
    sched.setup_jobs()

    pending = signal_store.pending()
    logging.info(
        "startup: version=%s bind=%s:%d data_dir=%s pending_signals=%d",
        cfg["version"], cfg["host"], cfg["port"], cfg["data_dir"], len(pending))
    if pending:
        logging.info("pending signals carried over: %s", ", ".join(pending))

    started_epoch = time.time()
    httpd = server_mod.WatchdogHTTPServer(
        cfg,
        {"scheduler": sched, "bot_state": bot_state, "signals": signal_store,
         "features": {
             "oci_accounts": sorted(oci_clients),
             "oci_configured": sorted(cfg["oci_accounts"]),
             "aliusage": cfg["aliyun"]["enabled"],
             "vnstat": vnstat_ready,
             "heartbeats": [k for k, a in cfg["oci_accounts"].items()
                            if a.get("hc_ping_url")],
         }},
        started_epoch)

    # ---- threads ------------------------------------------------------------
    sched.start()
    bot_thread = threading.Thread(
        target=bot_mod.run_bot_loop, args=(cfg, bot, bot_state),
        name="tg-bot", daemon=True)
    bot_thread.start()

    stopping = threading.Event()

    def _handle_signal(signum, _frame):
        if stopping.is_set():
            return
        stopping.set()
        logging.info("signal %s received, shutting down", signum)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        sched.stop()
        sched.join(timeout=3)
        try:
            httpd.server_close()
        except Exception:
            pass
        logging.info("watchdog-spark stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
