#!/usr/bin/env python3
"""Signal store and poller (adapted from the reference signal-poller.py).

Signal path on UPPcoder Spark: each VPS POSTs {host, level} to /signal with
the shared secret header; the endpoint writes a flag file with the same name
the old SSH forced-command path used (<host>-<level>). The poller scans the
flag dir every 5 minutes and sends the fixed text to the alert chat; the flag
is deleted on success and kept on failure for the next round (identical
semantics to the reference).

24 fixed texts (8 hosts x warn/critical/test) are copied verbatim from the
reference signal-poller.py so messages do not change.
"""

import logging
import re
import threading
import time
from pathlib import Path

from tg import send_plain

HOST_NAMES = {
    "cdt": "CDT",
    "ash01": "阿什本-01",
    "ash02": "阿什本-02",
    "tok01": "东京-01",
    "tok02": "东京-02",
    "sg01": "新加坡-01",
    "sg02": "新加坡-02",
    "rak01": "RAKsmart 硅谷",
}
ORACLE_HOSTS = ("ash01", "ash02", "tok01", "tok02", "sg01", "sg02")
WARN_GB_CDT = 160    # cdt 预警阈值
CRIT_GB_CDT = 180    # cdt 关机阈值
WARN_GB_ORACLE = "4TB"      # 甲骨文预警阈值（本机临界 4.5TB 的预警档）
CRIT_GB_ORACLE = "4.5TB"    # 甲骨文关机阈值
WARN_GB_RAK = "2TB"         # RAKsmart 预警阈值（停服阈值 2.8TB 的预警档）
CRIT_GB_RAK = "2.8TB"       # RAKsmart 停服阈值（停节点服务，不关机）
ORACLE_SUFFIX = "（账号共享 10TB，本机临界 4.5TB）"

LEVELS = ("warn", "critical", "test")


def _build_signal_messages():
    """8 台 × 3 级共 24 条固定文案（与参考实现逐字一致）。"""
    messages = {}
    messages["cdt-test"] = "🧪 信号通道测试：CDT 看门狗信号通道正常"
    messages["cdt-warn"] = ("⚠️ 阿里云香港 CDT 当月流量（vnstat 内部统计）已达 160GB，"
                            "接近 180GB 关机阈值，请留意。")
    messages["cdt-critical"] = ("🚨 阿里云香港 CDT 当月流量（vnstat 内部统计）已达 180GB，"
                                "正在关机断流量。")
    for host in ORACLE_HOSTS:
        name = HOST_NAMES[host]
        messages[f"{host}-test"] = f"🧪 信号通道测试：{name} 看门狗信号通道正常"
        messages[f"{host}-warn"] = (
            f"⚠️ {name} 当月流量（vnstat 内部统计）已达 {WARN_GB_ORACLE}，"
            f"接近 {CRIT_GB_ORACLE} 关机阈值，请留意。{ORACLE_SUFFIX}"
        )
        messages[f"{host}-critical"] = (
            f"🚨 {name} 当月流量（vnstat 内部统计）已达 {CRIT_GB_ORACLE}，"
            f"正在关机断流量。{ORACLE_SUFFIX}"
        )
    messages["rak01-test"] = "🧪 信号通道测试：RAKsmart 硅谷看门狗信号通道正常"
    messages["rak01-warn"] = (
        f"⚠️ RAKsmart 硅谷当月流量（vnstat 内部统计）已达 {WARN_GB_RAK}，"
        f"接近 {CRIT_GB_RAK} 停服阈值，请留意。"
    )
    messages["rak01-critical"] = (
        f"🚨 RAKsmart 硅谷当月流量（vnstat 内部统计）已达 {CRIT_GB_RAK}，"
        f"正在停止节点服务。"
    )
    return messages


SIGNAL_MESSAGES = _build_signal_messages()

_FLAG_RE = re.compile(r"^(?P<host>[a-z0-9]+)-(?P<level>warn|critical|test)$")


class SignalStore:
    def __init__(self, signals_dir):
        self.dir = Path(signals_dir)
        self._lock = threading.Lock()

    def ensure_dir(self):
        self.dir.mkdir(parents=True, exist_ok=True)

    def pending(self):
        """Names of known pending flags (sorted)."""
        try:
            names = {p.name for p in self.dir.iterdir() if p.is_file()}
        except OSError:
            return []
        return sorted(n for n in names if n in SIGNAL_MESSAGES)

    def queue(self, host, level):
        """Write a flag file. Returns 'queued' or 'already_pending'.
        Raises ValueError for unknown host/level (kept out of the file system)."""
        if host not in HOST_NAMES:
            raise ValueError(f"unknown host: {host}")
        if level not in LEVELS:
            raise ValueError(f"unknown level: {level}")
        name = f"{host}-{level}"
        with self._lock:
            self.ensure_dir()
            flag = self.dir / name
            if flag.exists():
                return "already_pending"
            flag.write_text(str(int(time.time())) + "\n", encoding="utf-8")
            return "queued"

    def poll_once(self, token, chat_id):
        """Send one TG message per pending flag; delete flag on success,
        keep on failure (same semantics as the reference poller).
        Returns (handled, ok_count)."""
        flags = self.pending()
        if not flags:
            return 0, 0
        handled = ok = 0
        for name in flags:
            text = SIGNAL_MESSAGES[name]
            if send_plain(token, chat_id, text):
                try:
                    (self.dir / name).unlink()
                except OSError as e:
                    # 已发送但删不掉：下一轮会重复发一次，比丢消息好
                    logging.warning("TG sent but unlink %s failed: %s",
                                    name, str(e)[:150])
                logging.info("sent signal %s, flag removed", name)
                ok += 1
            handled += 1
        return handled, ok
