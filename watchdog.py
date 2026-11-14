#!/usr/bin/env python3
"""Oracle traffic watchdog logic (adapted from the reference oci-watchdog.py).

Behaviour preserved from the reference:
  - monthly VCN usage per account via the OCI Usage API, compared against a
    9216 GB (9 TB) log threshold
  - since 2026-11-11 external stop-on-overuse is disabled: overage only logs a
    warning (no stop, no TG, no state change); the six in-box vnstat watchdogs
    keep stopping instances at their own 4.5 TB thresholds
  - monthly-1st restarts of instances listed in state["stopped_by_watchdog"]
    (legacy state files remain compatible)
  - healthchecks.io heartbeat after each successful check; <url>/fail plus a
    TG alert on exception; restart runs never ping

Differences on Spark: cron is replaced by the in-process scheduler; heartbeats
come from HC_PING_URL_<ACCT> env (never logged); TG comes from TG_BOT_TOKEN.
"""

import logging
from datetime import datetime, timezone

import oci as oci_client
import state as state_store
import tg as tg_client


def ping_hc(url, fail=False, timeout=10):
    """GET heartbeat URL. Failures log a warning and never raise. The URL
    itself (it embeds a UUID) is never logged."""
    if fail:
        url = url.rstrip("/") + "/fail"
    try:
        import urllib.request
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
        logging.info("HC ping ok (HTTP %s)", status)
        return True
    except Exception as e:
        logging.warning("HC ping failed: %s", str(e)[:150])
        return False


def notify_check_failure(cfg, account, error):
    """/fail heartbeat + TG alert; every failure here only logs, never raises."""
    hc_url = account.get("hc_ping_url")
    if hc_url:
        ping_hc(hc_url, fail=True)
    summary = f"{type(error).__name__}: {error}"[:200]
    msg = (
        f"🚨 看门狗检查失败\n"
        f"账号：甲骨文{account['display_name']}\n"
        f"异常：{summary}\n"
        f"请检查 Spark（UPPcoder）看门狗。"
    )
    try:
        tg_client.send_plain(cfg["tg_bot_token"], cfg["alert_chat_id"], msg)
    except Exception as e:
        logging.error("TG failure alert failed: %s", e)


def check_mode(cfg, client, account):
    """常规检查：查当月用量并记日志；超阈值只记 warning（外部停机已关闭，
    由各机内部 vnstat 看门狗接管）。与参考 check_mode 语义一致。"""
    threshold = cfg["watchdog_threshold_gb"]
    usage_gb = client.get_monthly_vcn_gb()
    logging.info("Usage %.2f GB / threshold %.2f GB (%.1f%%)",
                 usage_gb, threshold, usage_gb / threshold * 100)
    if usage_gb < threshold:
        logging.info("Usage below threshold, nothing to do.")
        return
    logging.warning(
        "Usage %.2f GB OVER threshold %.2f GB (%.1f%%)，但外部按流量停机已关闭"
        "（2026-11-11 起由内部 vnstat 看门狗接管，每台 4.5TB 关机），本次不停机。",
        usage_gb, threshold, usage_gb / threshold * 100,
    )


def restart_mode(cfg, client, account, state_file):
    """每月 1 号重启之前被脚本停掉的实例。与参考 restart_mode 语义一致。"""
    state = state_store.load_state(state_file,
                                   {"stopped_by_watchdog": {},
                                    "last_notified_month": ""})
    stopped = state.get("stopped_by_watchdog") or {}
    if not stopped:
        logging.info("No instances stopped by watchdog, nothing to restart.")
        return
    restarted = []
    for ocid, info in list(stopped.items()):
        name = info.get("name", ocid)
        try:
            cur = client.get_instance_state(ocid)
        except oci_client.OciError as e:
            logging.warning("instance get failed for %s: %s", name, str(e)[:150])
            continue
        logging.info("%s current state: %s", name, cur)
        if cur == "STOPPED":
            client.start_instance(ocid)
            restarted.append(name)
            del state["stopped_by_watchdog"][ocid]
        else:
            logging.info("%s is %s, not starting (leaving in state)", name, cur)
    if restarted:
        state_store.save_state(state_file, state)
        msg = (
            f"✅ 甲骨文{account['display_name']}账号流量已重置\n"
            f"新月份开始，已重启实例：{', '.join(restarted)}\n"
            f"本月免费额度 10 TB 已恢复。"
        )
        try:
            tg_client.send_plain(cfg["tg_bot_token"], cfg["alert_chat_id"], msg)
        except Exception as e:
            logging.error("TG notification failed: %s", e)
    else:
        state_store.save_state(state_file, state)


# ---------------------------------------------------------------------------
# monthly-restart due logic (pure, unit-testable; replaces the cron entries
# "5/15/25 0 1 * *" with a state-marked catch-up on the 1st)
# ---------------------------------------------------------------------------

def month_key(now):
    return now.strftime("%Y-%m")


def restart_due(now, restart_after_min, last_done_month):
    """True when the monthly restart job should run for this account.

    now: UTC datetime. Runs once per month, on day 1, at/after
    restart_after_min minutes past midnight UTC; if the process was down at
    that minute it still runs later the same day (cron would have skipped it;
    catching up the restart on the 1st is harmless and keeps the intent).
    """
    if now.day != 1:
        return False
    if last_done_month == month_key(now):
        return False
    deadline = now.replace(hour=0, minute=restart_after_min, second=0,
                           microsecond=0)
    return now >= deadline


def run_oci_check(cfg, client, account, hc_ping=True):
    """One scheduled OCI check for one account; heartbeat + failure alert."""
    started = datetime.now(timezone.utc)
    try:
        check_mode(cfg, client, account)
    except Exception as e:
        logging.exception("watchdog check failed for %s: %s", account["key"], e)
        notify_check_failure(cfg, account, e)
        return
    logging.info("check finished for %s in %.1fs",
                 account["key"], (datetime.now(timezone.utc) - started).total_seconds())
    if hc_ping and account.get("hc_ping_url"):
        ping_hc(account["hc_ping_url"])
