#!/usr/bin/env python3
"""Telegram long-polling bot (adapted from the reference tg-bot.py).

Runs in its own thread while the scheduler and the HTTP server run in others;
the long poll (timeout=30) blocks this thread only.

Commands:
  /vnstat [host]   month usage from SSH vnstat --json (unchanged VPS side)
  /aliusage        Aliyun CDT usage + cdt-hk status, only when ALIYUN_* env set
  /help, /start    help

Safety preserved from the reference:
  - only ALLOWED_CHAT_ID is answered; other chats are ignored (logged without
    message content)
  - the token never appears in logs; the global scrubber is defense in depth

Failure behaviour: getUpdates errors are logged with a growing backoff
(5 s -> BOT_BACKOFF_MAX, default 60 s). An invalid token logs one clear ERROR
per backoff cycle and keeps the loop alive -- the HTTP server and scheduler
are unaffected (verified by the self-test).
"""

import logging
import time
from datetime import datetime, timedelta, timezone

import aliyun
import tg as tg_client
import vnstat as vnstat_mod
from vnstat import VNSTAT_HOSTS, VNSTAT_HOST_ORDER

ALLOWED_CHAT_ID_DEFAULT = 1379913858
BEIJING_TZ = timezone(timedelta(hours=8))

HELP_TEXT_BASE = (
    "\U0001f916 看门狗流量查询机器人（Spark）\n\n"
    "可用命令：\n"
    "/vnstat - 查询全部机器当月 vnstat 流量\n"
    "/vnstat <机器代号> - 只查一台（例如 /vnstat cdt）\n"
    "可查的机器：" + ",".join(VNSTAT_HOST_ORDER) + "\n"
)


def build_help_text(aliyun_enabled):
    text = HELP_TEXT_BASE
    if aliyun_enabled:
        text += "/aliusage - 查询阿里云香港 CDT 当月用量与实例状态\n"
    text += "/help - 显示本帮助"
    return text


def build_bot_commands(aliyun_enabled):
    commands = [
        {"command": "vnstat",
         "description": "查询全部机器 vnstat 当月流量（/vnstat 或 /vnstat <代号>）"},
    ]
    if aliyun_enabled:
        commands.append({"command": "aliusage",
                         "description": "查询阿里云香港 CDT 当月用量与实例状态"})
    commands.append({"command": "help", "description": "显示帮助"})
    return commands


# ---------- 回复格式化（纯函数，逐字取自参考实现） ----------
def html_escape(text):
    return (str(text).replace("&", "&amp;")
                     .replace("<", "&lt;")
                     .replace(">", "&gt;"))


def format_bar(gb, pct_base, width=10):
    if pct_base <= 0:
        ratio = 0.0
    else:
        ratio = gb / pct_base
    filled = int(round(min(max(ratio, 0.0), 1.0) * width))
    return "▓" * filled + "░" * (width - filled)


def format_emoji(gb, host):
    warn = float(host["warn_gb"])
    thr = float(host["threshold_gb"])
    if gb >= thr:
        return "🔴"
    if gb >= warn:
        return "🟡"
    return "🟢"


def format_vnstat_usage(host_key, gb, now=None):
    now = now or datetime.now(BEIJING_TZ)
    host = VNSTAT_HOSTS[host_key]
    name = host["display_name"]
    thr = float(host["threshold_gb"])
    emoji = format_emoji(gb, host)
    pct_base = float(host["threshold_gb"]) if "interface" in host else float(host["limit_gb"])
    pct = gb / pct_base * 100 if pct_base else 0
    bar = format_bar(gb, pct_base)
    esc_name = html_escape(name)
    if "interface" in host:
        if host.get("account_limit_gb") == 10240.0 and thr == 9216.0:
            total_label = "账号 10TB（本机临界 9TB）"
            extra_line = "账号 10TB：本账号单机，本机 9TB 关机留 1TB 余量"
        elif host.get("account_limit_gb") == 10240.0:
            total_label = "账号共享 10TB（本机临界 4.5TB）"
            extra_line = "账号共享 10TB：一个账号 2 台机器，两台合计不超 9TB"
        else:
            total_label = f"月 {host['account_limit_gb']/1024:.0f}TB（临界 {thr/1024:.1f}TB）"
            extra_line = None
        action = host.get("action", "自动关机")
        lines = [
            f"\U0001f4ca {esc_name}流量（vnstat，{now.year}年{now.month}月）",
            "",
            f"{emoji} {host['flag']} {esc_name}：<code>{gb:.2f} GB</code> / {html_escape(total_label)}"
            f"（<code>{pct:.1f}%</code>）",
            f"{bar}",
            "",
            f"内部看门狗阈值：<code>{thr:g} GB</code>/月（{thr/1024:.1f}TB），超阈值{action}",
        ]
        if extra_line:
            lines.append(html_escape(extra_line))
    else:
        limit = float(host["limit_gb"])
        lines = [
            f"\U0001f4ca {esc_name}流量（vnstat，{now.year}年{now.month}月）",
            "",
            f"{emoji} {host['flag']} {esc_name}：<code>{gb:.2f} GB</code> / <code>{limit:g} GB</code>"
            f"（<code>{pct:.1f}%</code>）",
            f"{bar}",
            "",
            f"内部看门狗阈值：<code>{thr:g} GB</code>/月，超阈值自动关机",
            f"免费额度：<code>{limit:g} GB</code>/月",
        ]
    return "\n".join(lines)


def format_vnstat_all(results, now=None):
    now = now or datetime.now(BEIJING_TZ)
    lines = [f"\U0001f4ca 全部机器流量（vnstat，{now.year}年{now.month}月）", ""]
    counts = {"green": 0, "yellow": 0, "red": 0}
    for key in VNSTAT_HOST_ORDER:
        host = VNSTAT_HOSTS[key]
        res = results.get(key, {})
        if res.get("gb") is None:
            lines.append(f"{host['flag']} {html_escape(host['display_name'])}：查询超时/失败")
            continue
        gb = res["gb"]
        emoji = format_emoji(gb, host)
        if "interface" in host:
            thr = float(host["threshold_gb"])
            pct_base = thr
            pct = gb / thr * 100 if thr else 0
            if host.get("account_limit_gb") == 10240.0 and thr == 9216.0:
                total_label = "账号 10TB（本机临界 9TB）"
            elif host.get("account_limit_gb") == 10240.0:
                total_label = "账号共享 10TB（本机临界 4.5TB）"
            else:
                total_label = f"月 {host['account_limit_gb']/1024:.0f}TB（临界 {thr/1024:.1f}TB）"
        else:
            limit = float(host["limit_gb"])
            pct_base = limit
            pct = gb / limit * 100 if limit else 0
            total_label = f"{limit:g} GB"
        bar = format_bar(gb, pct_base)
        lines.append(f"{emoji} {host['flag']} {html_escape(host['display_name'])}："
                     f"<code>{gb:.2f} GB</code> / {html_escape(total_label)}"
                     f"（<code>{pct:.1f}%</code>）{bar}")
        if gb >= float(host["threshold_gb"]):
            counts["red"] += 1
        elif gb >= float(host["warn_gb"]):
            counts["yellow"] += 1
        else:
            counts["green"] += 1
    lines.append("")
    lines.append(f"🟢 {counts['green']} 台 | 🟡 {counts['yellow']} 台 | 🔴 {counts['red']} 台")
    lines.append("")
    lines.append("甲骨文临界：阿什本每台 4.5TB（账号共享 10TB，两台合计不超 9TB）；东京-02/新加坡-01 每台 9TB（账号 10TB 单机），超临界自动关机")
    for key in VNSTAT_HOST_ORDER:
        host = VNSTAT_HOSTS[key]
        if host.get("action"):
            thr = float(host["threshold_gb"])
            lines.append(f"{html_escape(host['display_name'])}临界 {thr/1024:.1f}TB"
                         f"（月 {host['account_limit_gb']/1024:.0f}TB），超临界{host['action']}")
    return "\n".join(lines)


# ---------- 命令处理 ----------
class Bot:
    def __init__(self, cfg, vnstat_keys, vnstat_enabled):
        self.cfg = cfg
        self.vnstat_keys = vnstat_keys
        self.vnstat_enabled = vnstat_enabled
        self.help_text = build_help_text(cfg["aliyun"]["enabled"])
        self.bot_commands = build_bot_commands(cfg["aliyun"]["enabled"])

    def _query_vnstat(self, host_key):
        if not self.vnstat_enabled:
            raise RuntimeError(
                "vnstat 未配置：需要 VNSTAT_SSH_KEY 且容器里有 ssh 客户端")
        key_path = self.vnstat_keys.path()
        if not key_path:
            raise RuntimeError("vnstat key 未就绪")
        return vnstat_mod.query_vnstat(host_key, key_path)

    def handle_command(self, text):
        """解析命令并执行查询，返回回复文本；非命令返回 None。"""
        if not text:
            return None
        first = text.strip().split()[0] if text.strip() else ""
        cmd = first.split("@")[0].lower()
        if cmd in ("/help", "/start"):
            return self.help_text
        if cmd == "/vnstat":
            parts = text.strip().split()
            args = parts[1:] if len(parts) > 1 else []
            if not args:
                results = {}
                for key in VNSTAT_HOST_ORDER:
                    try:
                        results[key] = {"gb": self._query_vnstat(key), "error": None}
                    except TimeoutError:
                        logging.warning("%s vnstat query timed out", key)
                        results[key] = {"gb": None, "error": "timeout"}
                    except Exception as e:
                        logging.warning("%s vnstat query failed: %s", key, str(e)[:150])
                        results[key] = {"gb": None, "error": "failed"}
                return format_vnstat_all(results)
            host_key = args[0].lower()
            if host_key not in VNSTAT_HOSTS:
                return f"暂不支持，可查的机器：{','.join(VNSTAT_HOST_ORDER)}"
            try:
                gb = self._query_vnstat(host_key)
            except TimeoutError:
                return "查询超时，请稍后再试"
            except Exception as e:
                logging.warning("vnstat query failed: %s", str(e)[:150])
                return "查询失败，请稍后再试"
            return format_vnstat_usage(host_key, gb)
        if cmd == "/aliusage":
            if not self.cfg["aliyun"]["enabled"]:
                return "aliusage 未启用：需要设置 ALIYUN_ACCESS_KEY_ID / ALIYUN_ACCESS_KEY_SECRET"
            try:
                usage_gb, instances = aliyun.query_aliusage(
                    self.cfg["aliyun"]["access_key_id"],
                    self.cfg["aliyun"]["access_key_secret"],
                    self.cfg["aliyun"]["region"])
            except aliyun.AliyunApiError as e:
                logging.warning("aliusage failed: %s", str(e)[:150])
                return "查询失败，请稍后再试"
            return aliyun.format_aliusage(usage_gb, instances)
        if cmd.startswith("/"):
            return "未知命令，发送 /help 查看可用命令"
        return None

    def process_update(self, update, token):
        msg = update.get("message") or {}
        chat_id = (msg.get("chat") or {}).get("id")
        text = msg.get("text") or ""
        if chat_id != self.cfg["alert_chat_id"]:
            if chat_id is not None:
                logging.info("Ignored message from unauthorized chat_id=%s", chat_id)
            return False
        reply = self.handle_command(text)
        if reply is None:
            return False
        logging.info("Replying to command: %s", text.strip().split()[0][:20])
        tg_client.send_html(token, chat_id, reply)
        return True


def run_bot_loop(cfg, bot, bot_state):
    """Long-polling loop. Never exits; errors back off instead of crash-looping."""
    token = cfg["tg_bot_token"]
    backoff = 5.0
    logging.info("TG bot thread started, long polling (only chat_id=%s)",
                 cfg["alert_chat_id"])
    tg_client.register_commands(token, bot.bot_commands)
    bot_state.started = True
    offset = None
    while True:
        try:
            payload = {"timeout": cfg["bot_poll_timeout"]}
            if offset is not None:
                payload["offset"] = offset
            result = tg_client.tg_call(token, "getUpdates", payload,
                                       timeout=cfg["bot_poll_timeout"] + 5)
            if not result.get("ok"):
                raise tg_client.TgError("getUpdates not ok")
            updates = result.get("result", [])
            now = time.time()
            bot_state.note_ok(now)
            backoff = 5.0
            for update in updates:
                offset = update["update_id"] + 1
                try:
                    bot.process_update(update, token)
                except Exception:
                    logging.exception("Failed to process update %s",
                                      update.get("update_id"))
        except tg_client.TgUnauthorized as e:
            # Invalid/revoked token: one clear ERROR per backoff cycle, loop
            # stays alive, other threads unaffected, no hot retry loop.
            bot_state.note_error(str(e), time.time(), unauthorized=True)
            logging.error(
                "TG token rejected by Telegram (%s). Check TG_BOT_TOKEN; "
                "retrying every %ss; HTTP server and scheduler keep running.",
                e, cfg["bot_backoff_max"])
            time.sleep(cfg["bot_backoff_max"])
        except tg_client.TgError as e:
            bot_state.note_error(str(e), time.time())
            logging.warning("getUpdates failed: %s (retry in %.0fs)",
                            e, backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, cfg["bot_backoff_max"])
        except Exception as e:  # noqa: BLE001 -- the loop must survive anything
            bot_state.note_error(f"{type(e).__name__}: {e}", time.time())
            logging.exception("unexpected bot loop error; retrying in %.0fs", backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, cfg["bot_backoff_max"])
