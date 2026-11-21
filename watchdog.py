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
  - healthchecks.io heartbeat after each successful check; restart runs never
    ping
  - since 2026-11-20 the <url>/fail ping + TG alert on a check exception are
    gated: they fire only after WATCHDOG_FAIL_ALERT_THRESHOLD (default 3,
    config.py) consecutive failed checks for the account; any successful check
    resets the count; the count is persisted per account via state.py
    (<DATA_DIR>/state/failgate-<acct>.json) and survives app restarts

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


# ---------------------------------------------------------------------------
# fail gate (2026-11-20): consecutive-failure counting before the /fail + TG
# alert. The old behaviour alerted on the very first exception, which flapped
# healthchecks DOWN and TG-alerted on every transient glitch. Now the count
# only opens the gate at WATCHDOG_FAIL_ALERT_THRESHOLD (cfg key
# fail_alert_threshold, default 3 in config.py).
#
# One counter per account, persisted through state.py in a per-account file
# (<DATA_DIR>/state/failgate-<acct>.json) so it survives app restarts.
# Callers that pass no state file fall back to an in-memory dict, which
# resets to zero when the process restarts.
# ---------------------------------------------------------------------------

_MEM_FAIL_COUNTS = {}


def _load_fail_count(state_file, account_key):
    """Current consecutive-failure count (0 when unknown or corrupt)."""
    if state_file is None:
        return _MEM_FAIL_COUNTS.get(account_key, 0)
    st = state_store.load_state(state_file, {"consecutive_failures": 0})
    n = st.get("consecutive_failures", 0)
    return n if isinstance(n, int) and n > 0 else 0


def _save_fail_count(state_file, account_key, count):
    if state_file is None:
        _MEM_FAIL_COUNTS[account_key] = count
        return
    state_store.save_state(state_file, {"consecutive_failures": count})


def record_check_success(state_file, account_key):
    """检查成功：连续失败计数清零（闸门复位，下一次失败重新从 1 数）。"""
    if _load_fail_count(state_file, account_key) != 0:
        logging.info("fail gate: consecutive-failure count reset for %s",
                     account_key)
        _save_fail_count(state_file, account_key, 0)


def record_check_failure(cfg, account, error, state_file=None):
    """检查失败：连续失败计数 +1 并落盘；达到阈值才放行告警。

    计数 < 阈值（cfg["fail_alert_threshold"]，默认 3）时只记日志，不发
    /fail、不发 TG；计数达到阈值时调用 notify_check_failure 发 <url>/fail +
    TG（每次失败连击只告警一次），之后的失败继续只记日志，直到某次检查
    成功把计数清零。/fail 与 TG 告警都只经此函数放行（闸门唯一出口）。
    """
    key = account["key"]
    count = _load_fail_count(state_file, key) + 1
    _save_fail_count(state_file, key, count)
    threshold = int(cfg["fail_alert_threshold"])
    summary = f"{type(error).__name__}: {error}"[:150]
    if count < threshold:
        logging.warning("check failed for %s: %s (%d/%d consecutive, below "
                        "fail-gate threshold %d -- no /fail ping, no TG alert)",
                        key, summary, count, threshold, threshold)
        return
    if count > threshold:
        # streak continues: the alert already went out for this streak
        logging.warning("check failed for %s: %s (consecutive %d, fail gate "
                        "already fired for this streak, staying silent)",
                        key, summary, count)
        return
    logging.error("check failed for %s %d consecutive time(s) -- sending "
                  "/fail ping + TG alert", key, count)
    notify_check_failure(cfg, account, error, consecutive=count)


def notify_check_failure(cfg, account, error, consecutive=None):
    """/fail heartbeat + TG alert; every failure here only logs, never raises.

    Called only by record_check_failure (the fail gate) -- there is no other
    path to <url>/fail or the failure TG alert; this function always sends.
    """
    hc_url = account.get("hc_ping_url")
    if hc_url:
        ping_hc(hc_url, fail=True)
    summary = f"{type(error).__name__}: {error}"[:200]
    streak = "" if consecutive is None else f"连续失败：{consecutive} 次\n"
    msg = (
        f"🚨 看门狗检查失败\n"
        f"账号：甲骨文{account['display_name']}\n"
        f"异常：{summary}\n"
        + streak +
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


def run_oci_check(cfg, client, account, hc_ping=True, fail_state_file=None):
    """One scheduled OCI check for one account; heartbeat + gated failure alert.

    fail_state_file: where the per-account consecutive-failure count is
    persisted (e.g. <state>/failgate-<acct>.json via state.py, so the count
    survives app restarts); None counts in memory only, which resets on
    restart. Success resets the count; a failure is only alerted when the
    count reaches cfg["fail_alert_threshold"] (see record_check_failure).
    """
    started = datetime.now(timezone.utc)
    try:
        check_mode(cfg, client, account)
    except Exception as e:
        logging.exception("watchdog check failed for %s: %s", account["key"], e)
        record_check_failure(cfg, account, e, fail_state_file)
        return
    record_check_success(fail_state_file, account["key"])
    logging.info("check finished for %s in %.1fs",
                 account["key"], (datetime.now(timezone.utc) - started).total_seconds())
    if hc_ping and account.get("hc_ping_url"):
        ping_hc(account["hc_ping_url"])
