#!/usr/bin/env python3
"""vnstat month-usage queries over SSH (adapted from the reference tg-bot.py).

The target machines' authorized_keys restrict the key to a forced command that
runs `vnstat --json` only -- that part is unchanged on the VPSes. What changes
on Spark: the private key material comes from VNSTAT_SSH_KEY (env or .env) and
is materialized into DATA_DIR/keys with 0600 so `ssh -i` can use it.

If ssh is missing from the image or no key is configured, /vnstat degrades to
a clear error message; nothing else is affected.
"""

import json
import logging
import os
import shutil
import stat
import subprocess
import tempfile
import threading
from pathlib import Path

# 机器配置逐字复制自参考 tg-bot.py（地址/阈值是基础设施信息，非机密）
VNSTAT_HOSTS = {
    "cdt": {
        "display_name": "阿里云香港 CDT",
        "flag": "\U0001f1ed\U0001f1f0",
        "ssh_target": "alpine@8.217.149.23",
        # cdt 不填 interface：CDT 只有一个网口，回退到 interfaces[0]（保持原行为）
        "limit_gb": 200.0,
        "account_limit_gb": 200.0,
        "threshold_gb": 180.0,
        "warn_gb": 160.0,
    },
    "ash01": {
        "display_name": "阿什本-01",
        "flag": "\U0001f1fa\U0001f1f8",
        "ssh_target": "root@129.80.179.99",
        "interface": "ens3",
        "account_limit_gb": 10240.0,
        "threshold_gb": 4608.0,
        "warn_gb": 4096.0,
    },
    "ash02": {
        "display_name": "阿什本-02",
        "flag": "\U0001f1fa\U0001f1f8",
        "ssh_target": "root@129.80.35.100",
        "interface": "ens3",
        "account_limit_gb": 10240.0,
        "threshold_gb": 4608.0,
        "warn_gb": 4096.0,
    },
    "tok01": {
        "display_name": "东京-01",
        "flag": "\U0001f1ef\U0001f1f5",
        "ssh_target": "root@138.3.218.220",
        "interface": "ens3",
        "account_limit_gb": 10240.0,
        "threshold_gb": 4608.0,
        "warn_gb": 4096.0,
    },
    "tok02": {
        "display_name": "东京-02",
        "flag": "\U0001f1fa\U0001f1f8",
        "ssh_target": "ubuntu@168.110.37.160",
        "interface": "ens3",
        "account_limit_gb": 10240.0,
        "threshold_gb": 4608.0,
        "warn_gb": 4096.0,
    },
    "sg01": {
        "display_name": "新加坡-01",
        "flag": "\U0001f1f8\U0001f1ec",
        "ssh_target": "root@168.107.95.222",
        "interface": "ens3",
        "account_limit_gb": 10240.0,
        "threshold_gb": 4608.0,
        "warn_gb": 4096.0,
    },
    "sg02": {
        "display_name": "新加坡-02",
        "flag": "\U0001f1f8\U0001f1ec",
        "ssh_target": "root@140.245.124.221",
        "interface": "ens3",
        "account_limit_gb": 10240.0,
        "threshold_gb": 4608.0,
        "warn_gb": 4096.0,
    },
    "rak01": {
        "display_name": "RAKsmart 硅谷",
        "flag": "\U0001f1fa\U0001f1f8",
        "ssh_target": "root@198.2.236.2",
        "interface": "ens7",
        "ssh_port": 58967,
        "account_limit_gb": 3072.0,
        "threshold_gb": 2867.0,
        "warn_gb": 2048.0,
        "action": "停节点服务",
    },
}
VNSTAT_HOST_ORDER = ["cdt", "ash01", "ash02", "tok01", "tok02", "sg01", "sg02", "rak01"]

SSH_TIMEOUT = 30


def parse_vnstat_month_gb(payload, now=None, interface=None):
    """从 vnstat --json 输出解析当月 RX+TX 总和（GB）。纯函数，可单测。
    interface 有值时按 name 精确匹配网口（甲骨文物理网口 ens3；interfaces[0]
    经常是 docker0/docker 网桥），找不到该网口返回 0.0；没值时用 interfaces[0]。
    非法 payload / 找不到当月条目都返回 0.0。（逐字取自参考实现）"""
    if now is None:
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone(timedelta(hours=8)))  # 北京时间
    try:
        interfaces = payload["interfaces"]
        if interface is not None:
            selected = None
            for iface in interfaces:
                if iface.get("name") == interface:
                    selected = iface
                    break
            if selected is None:
                return 0.0
            month = selected["traffic"]["month"]
        else:
            month = interfaces[0]["traffic"]["month"]
        for entry in month:
            date = entry.get("date") or {}
            if date.get("year") == now.year and date.get("month") == now.month:
                rx = float(entry.get("rx") or 0)
                tx = float(entry.get("tx") or 0)
                return (rx + tx) / 1024**3
    except (KeyError, IndexError, TypeError, ValueError):
        return 0.0
    return 0.0


class VnstatKeys:
    """Materialize VNSTAT_SSH_KEY into DATA_DIR/keys (0700 dir, 0600 file)."""

    def __init__(self, keys_dir):
        self.keys_dir = Path(keys_dir)
        self._lock = threading.Lock()
        self._path = None

    def materialize(self, pem_text):
        with self._lock:
            self.keys_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.keys_dir, 0o700)
            key_path = self.keys_dir / "vnstat_query_key"
            data = pem_text if pem_text.endswith("\n") else pem_text + "\n"
            if key_path.exists() and key_path.read_text(encoding="utf-8") == data:
                os.chmod(key_path, 0o600)
                self._path = str(key_path)
                return self._path
            fd, tmp = tempfile.mkstemp(dir=str(self.keys_dir), suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(data)
                os.chmod(tmp, 0o600)
                os.replace(tmp, key_path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            self._path = str(key_path)
            return self._path

    def path(self):
        if self._path and os.path.exists(self._path):
            return self._path
        return None


def query_vnstat(host_key, key_path, timeout=SSH_TIMEOUT):
    """SSH 到目标机拉 vnstat --json（不传远程命令，authorized_keys forced command
    限制），返回当月 RX+TX 总和（GB）。逐字取自参考实现的执行与解析逻辑。"""
    host = VNSTAT_HOSTS[host_key]
    cmd = ["ssh", "-i", key_path,
           "-o", "BatchMode=yes",
           "-o", "ConnectTimeout=15",
           "-o", "StrictHostKeyChecking=yes"]
    if "ssh_port" in host:
        cmd += ["-p", str(host["ssh_port"])]
    cmd.append(host["ssh_target"])
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise TimeoutError(f"vnstat query timed out after {timeout}s") from e
    if result.returncode != 0:
        raise RuntimeError(
            f"vnstat ssh failed (exit {result.returncode}): {(result.stderr or '').strip()[:200]}")
    try:
        payload = json.loads(result.stdout)
    except (ValueError, TypeError) as e:
        raise RuntimeError(f"vnstat bad JSON output: {result.stdout.strip()[:200]}") from e
    return parse_vnstat_month_gb(payload, interface=host.get("interface"))
