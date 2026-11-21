#!/usr/bin/env python3
"""In-process scheduler (replaces cron on Spark).

Jobs, with the cadence of the reference crontabs:
  - OCI check per account every 30 min, staggered :00/:30 (ashburn),
    :10/:40 (tokyo), :20/:50 (singapore)   [cron: 0,30 / 10,40 / 20,50]
  - signal poller every 5 min, wall-clock anchored        [cron: */5]
  - monthly restart per account on day 1 at 00:05/00:15/00:25 UTC, once per
    month with same-day catch-up                          [cron: 5/15/25 0 1]

Tick loop runs every SCHED_TICK_SECONDS (default 20); each due job runs in its
own thread so a slow job never blocks the tick or the other jobs. A job that
is still running is skipped (logged) rather than overlapped. All job state is
kept in memory plus small state files: the monthly restart markers and the
per-account fail-gate consecutive-failure counters (watchdog.record_check_*).
"""

import logging
import threading
import time
from datetime import datetime, timezone

import state as state_store
import watchdog


def next_anchored(now_epoch, interval, offset=0):
    """Next epoch second at which (epoch - offset) crosses an interval boundary."""
    return ((now_epoch - offset) // interval + 1) * interval + offset


class Scheduler(threading.Thread):
    def __init__(self, cfg, paths, oci_clients, signal_store, restart_state_file):
        super().__init__(name="scheduler", daemon=True)
        self.cfg = cfg
        self.paths = paths
        self.oci_clients = oci_clients        # {account_key: OciClient}
        self.signal_store = signal_store
        self.restart_state_file = str(restart_state_file)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.jobs = {}                        # name -> status dict
        self.tick_count = 0
        self._running_jobs = set()
        restart_markers = state_store.load_state(
            self.restart_state_file, {"last_restart_month": {}})
        self.restart_markers = restart_markers.setdefault("last_restart_month", {})

    # -- job registration ---------------------------------------------------
    def _register(self, name, description):
        with self._lock:
            self.jobs[name] = {
                "description": description,
                "next_epoch": None, "last_epoch": None,
                "runs": 0, "errors": 0, "last_error": "",
            }

    def setup_jobs(self):
        poll_every = self.cfg["signal_poll_s"]
        for acct_key, client in self.oci_clients.items():
            acct = self.cfg["oci_accounts"][acct_key]
            self._register(f"oci_check_{acct_key}",
                           f"OCI usage check every {self.cfg['check_interval_s'] // 60} min "
                           f"(offset {acct['check_offset_s']}s)")
            self._register(f"oci_restart_{acct_key}",
                           "monthly restart on day 1 after 00:%02d UTC"
                           % acct["restart_after_min"])
            self._job_next(f"oci_check_{acct_key}",
                           next_anchored(time.time(), self.cfg["check_interval_s"],
                                         acct["check_offset_s"]))
        self._register("signal_poller", f"signal poller every {poll_every}s")
        self._job_next("signal_poller",
                       next_anchored(time.time(), poll_every, 0))
        logging.info("scheduler jobs: %s", ", ".join(sorted(self.jobs)))

    def _job_next(self, name, epoch):
        with self._lock:
            if name in self.jobs:
                self.jobs[name]["next_epoch"] = epoch

    def _job_done(self, name, error=None):
        with self._lock:
            job = self.jobs.get(name)
            if not job:
                return
            job["last_epoch"] = time.time()
            job["runs"] += 1
            if error:
                job["errors"] += 1
                job["last_error"] = str(error)[:200]
        with self._lock:
            self._running_jobs.discard(name)

    # -- worker -------------------------------------------------------------
    def _run_job(self, name, fn):
        with self._lock:
            if name in self._running_jobs:
                logging.warning("job %s still running, skipping this round", name)
                return
            self._running_jobs.add(name)
        t = threading.Thread(target=self._job_worker, args=(name, fn),
                             name=f"job-{name}", daemon=True)
        t.start()

    def _job_worker(self, name, fn):
        try:
            fn()
            self._job_done(name)
        except Exception as e:
            logging.exception("job %s failed: %s", name, e)
            self._job_done(name, error=e)

    def _check_oci_fn(self, acct_key):
        acct = self.cfg["oci_accounts"][acct_key]
        client = self.oci_clients[acct_key]
        fail_state_file = self.paths["state"] / f"failgate-{acct_key}.json"

        def fn():
            watchdog.run_oci_check(self.cfg, client, acct, hc_ping=True,
                                   fail_state_file=fail_state_file)
        return fn

    def _restart_fn(self, acct_key):
        acct = self.cfg["oci_accounts"][acct_key]
        client = self.oci_clients[acct_key]
        state_file = self.paths["state"] / f"oci-{acct_key}.json"

        def fn():
            watchdog.restart_mode(self.cfg, client, acct, state_file)
        return fn

    def run(self):
        logging.info("scheduler started (tick %ss)", self.cfg["tick_s"])
        while not self._stop.wait(self.cfg["tick_s"]):
            self.tick_count += 1
            logging.debug("scheduler tick %d", self.tick_count)
            now_epoch = time.time()
            now = datetime.now(timezone.utc)
            # OCI checks (only for accounts with a client)
            for acct_key in self.oci_clients:
                name = f"oci_check_{acct_key}"
                acct = self.cfg["oci_accounts"][acct_key]
                with self._lock:
                    due = now_epoch >= (self.jobs.get(name) or {}).get(
                        "next_epoch", float("inf"))
                if due:
                    self._job_next(name, next_anchored(
                        now_epoch, self.cfg["check_interval_s"],
                        acct["check_offset_s"]))
                    self._run_job(name, self._check_oci_fn(acct_key))
            # Signal poller
            with self._lock:
                poll_due = now_epoch >= (self.jobs.get("signal_poller") or {}).get(
                    "next_epoch", float("inf"))
            if poll_due:
                poll_every = self.cfg["signal_poll_s"]
                self._job_next("signal_poller",
                               next_anchored(now_epoch, poll_every, 0))

                def poll_fn():
                    handled, ok = self.signal_store.poll_once(
                        self.cfg["tg_bot_token"], self.cfg["alert_chat_id"])
                    if handled:
                        logging.info("signal poll: handled=%d sent_ok=%d", handled, ok)
                    else:
                        logging.debug("signal poll: 0 flags")
                self._run_job("signal_poller", poll_fn)
            # Monthly restarts
            for acct_key in self.oci_clients:
                acct = self.cfg["oci_accounts"][acct_key]
                if watchdog.restart_due(now, acct["restart_after_min"],
                                        self.restart_markers.get(acct_key)):
                    self.restart_markers[acct_key] = watchdog.month_key(now)
                    state_store.save_state(self.restart_state_file,
                                           {"last_restart_month": self.restart_markers})
                    logging.info("monthly restart due for %s, running", acct_key)
                    self._run_job(f"oci_restart_{acct_key}",
                                  self._restart_fn(acct_key))
        logging.info("scheduler stopped")

    def stop(self):
        self._stop.set()

    def status(self):
        now = time.time()
        with self._lock:
            out = {}
            for name, job in self.jobs.items():
                item = dict(job)
                item["last_epoch"] = job["last_epoch"]
                item["next_in_s"] = (None if job["next_epoch"] is None
                                     else round(job["next_epoch"] - now))
                out[name] = item
            out["_tick_count"] = self.tick_count
            return out
