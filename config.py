#!/usr/bin/env python3
"""Configuration for the UPPcoder Spark watchdog app.

All secrets come from environment variables. An app-root `.env` file (0600,
never committed to git) is loaded first and never overrides variables already
present in the environment. Values of secrets are never logged; a scrubbing
log filter (logutil.py) redacts them as defense in depth.

Env vars (names only -- values never logged):
  HOST / PORT          HTTP bind address. UPPcoder convention: the platform
                       sets PORT and expects the app on 127.0.0.1:8000 unless
                       HOST/PORT say otherwise (see flask-postgresql-starter).
  TG_BOT_TOKEN         (required) Telegram bot token.
  SIGNAL_SHARED_SECRET (required) shared secret for POST /signal, min 16 chars.
  TG_ALERT_CHAT_ID     Telegram chat id for alerts and bot replies,
                       default 1379913858 (kept from the reference system).
  DATA_DIR             data dir for flags/state/keys, default <app>/data
  OCI_<ACCT>_USER_OCID       OCI user OCID            (ACCT: ASHBURN|TOKYO|SINGAPORE)
  OCI_<ACCT>_FINGERPRINT     API key fingerprint
  OCI_<ACCT>_PRIVATE_KEY     private key: PEM text or base64(PEM)
  OCI_<ACCT>_REGION          tenancy home region, e.g. us-ashburn-1
  OCI_<ACCT>_PRIVATE_KEY_PASSPHRASE  optional
  WATCHDOG_THRESHOLD_GB      per-account monthly usage log threshold (GB),
                             default 9216 (9 TB, as in the reference watchdog)
  WATCHDOG_FAIL_ALERT_THRESHOLD  consecutive failed checks required before the
                             fail gate sends <url>/fail + the TG alert,
                             default 3; any successful check resets the count
                             (counter persisted under DATA_DIR/state)
  HC_PING_URL_<ACCT>         healthchecks.io heartbeat URL, optional
  ALIYUN_ACCESS_KEY_ID / ALIYUN_ACCESS_KEY_SECRET  optional, enables /aliusage
  ALIYUN_REGION              default cn-hongkong
  VNSTAT_SSH_KEY             optional OpenSSH private key (passphrase-less),
                             enables /vnstat; the current tg-vnstat-query key
                             can be pasted here
  OCI_CHECK_INTERVAL_MIN     default 30 (ops/self-test knob)
  SIGNAL_POLL_SECONDS        default 300 (ops/self-test knob)
  SCHED_TICK_SECONDS         default 20 (ops/self-test knob)
  BOT_POLL_TIMEOUT           default 30 (Telegram long-poll seconds)
  BOT_BACKOFF_MAX            default 60 (max seconds between retries on TG errors)
  LOG_LEVEL                  default INFO

Tenancy OCIDs and instance OCIDs are identifiers (they appear in the reference
implementation's code) and stay in code; user OCID, fingerprint, private key
and region are per-account credentials/configuration and come from the env.
"""

import base64
import os
import re
import shutil
from pathlib import Path

APP_VERSION = "spark-1.0.0"

ACCT_KEYS = ("ashburn", "tokyo", "singapore")

# Identifiers copied from the reference oci-watchdog.py (not secrets).
OCI_ACCOUNTS = {
    "ashburn": {
        "display_name": "阿什本",
        "tenancy_ocid": "ocid1.tenancy.oc1..aaaaaaaa2aik7tffcjjuf5iaif4lxsjgpewgoxibmm6ehzczcmkrpenhzsjq",
        "region_default": "us-ashburn-1",
        "instances": [
            {"name": "oracle|amd1",
             "ocid": "ocid1.instance.oc1.iad.anuwcljtl43rnqic3rynuosiotcd2cmg2q46mra6pwz4p6t4pittdqywtuaq"},
            {"name": "oracle|amd2",
             "ocid": "ocid1.instance.oc1.iad.anuwcljtl43rnqicu5hhnrg2mxqrvr5bs2wljlth7kg6vfmuoaf5erod5o3a"},
        ],
        "check_offset_s": 0,     # :00/:30 in the reference cron
        "restart_after_min": 5,  # monthly cron: 5 0 1 * *
    },
    "tokyo": {
        "display_name": "东京",
        "tenancy_ocid": "ocid1.tenancy.oc1..aaaaaaaabvviwf5r7dms67jyhxp2eia6k7nfe5mffvfwtpfbgtv57lwjwjta",
        "region_default": "ap-tokyo-1",
        "instances": [
            {"name": "26-9-22 15:40",
             "ocid": "ocid1.instance.oc1.ap-tokyo-1.anxhiljrhlj6qlicccvy77qmskr23nik3h7r2xkytkpk5dgunk2mxvadrqjq"},
            {"name": "26-9-25 15:32",
             "ocid": "ocid1.instance.oc1.ap-tokyo-1.anxhiljrhlj6qlicxcltnkw5oaol3624cx5qa26rlpoyizfzohgzel43c7qq"},
        ],
        "check_offset_s": 600,    # :10/:40
        "restart_after_min": 15,  # 15 0 1 * *
    },
    "singapore": {
        "display_name": "新加坡",
        "tenancy_ocid": "ocid1.tenancy.oc1..aaaaaaaah33d6adl7omkt2avmpkmw25ukya62f4hdg75oxfiotolnjmiahha",
        "region_default": "ap-singapore-1",
        "instances": [
            {"name": "26-10-21 12:21",
             "ocid": "ocid1.instance.oc1.ap-singapore-1.anzwsljr7csatkac6p4dfnkkslmyi4a2ijfnxp44ydcexo7kbi53gzfmqhsq"},
            {"name": "26-10-7 13:11",
             "ocid": "ocid1.instance.oc1.ap-singapore-1.anzwsljr7csatkac76mc55ueq3iqovtwnd56ygi2vnn4gipdx7jlvgtdtm5a"},
        ],
        "check_offset_s": 1200,   # :20/:50
        "restart_after_min": 25,  # 25 0 1 * *
    },
}


class ConfigError(Exception):
    """Raised with one or more clear, secret-free error messages."""


def load_dotenv(app_root, env=None, strict_perms=True):
    """Load KEY=VALUE lines from app_root/.env into os.environ.

    Existing env vars win (dotenv never overrides). Returns the list of key
    names loaded. Values are never logged. Raises ConfigError on an unreadable
    file or world/group-readable permissions when strict_perms is set.
    """
    env = env if env is not None else os.environ
    path = Path(app_root) / ".env"
    if not path.is_file():
        return []
    try:
        mode = path.stat().st_mode & 0o777
        if strict_perms and mode & 0o077:
            raise ConfigError(
                f".env permissions too open ({oct(mode)}): run chmod 600 .env")
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError(f".env unreadable: {e}") from e
    loaded = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip("'\"")
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise ConfigError(f".env line {lineno}: invalid variable name")
        if key not in env:
            env[key] = value
            loaded.append(key)
    return loaded


def _env_get(env, name):
    value = env.get(name)
    if value is not None and value.strip() == "":
        value = None
    return value


def _decode_pem(value, name):
    """Accept raw PEM or base64(PEM); return PEM text (never logged)."""
    value = value.strip()
    if "-----BEGIN" in value:
        return value.replace("\\n", "\n")
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
        if "-----BEGIN" in decoded:
            return decoded
    except Exception:
        pass
    raise ConfigError(f"{name}: not PEM text or base64 of a PEM file")


def build(env=None):
    """Validate the environment and return a config dict.

    Raises ConfigError listing every problem found (names only, no values).
    """
    env = env if env is not None else os.environ
    errors = []
    cfg = {"version": APP_VERSION}

    # --- app root / data dir ---
    cfg["app_root"] = str(Path(__file__).resolve().parent)
    cfg["data_dir"] = _env_get(env, "DATA_DIR") or str(
        Path(cfg["app_root"]) / "data")

    # --- required secrets ---
    missing = []
    token = _env_get(env, "TG_BOT_TOKEN")
    if token is None:
        missing.append("TG_BOT_TOKEN")
    shared = _env_get(env, "SIGNAL_SHARED_SECRET")
    if shared is None:
        missing.append("SIGNAL_SHARED_SECRET")
    if missing:
        errors.append(
            "missing required environment variables: " + ", ".join(missing)
            + " (the app refuses to start without them)")
    cfg["tg_bot_token"] = token or ""
    cfg["signal_shared_secret"] = shared or ""
    if shared is not None and len(shared) < 16:
        errors.append("SIGNAL_SHARED_SECRET must be at least 16 characters")

    # --- HTTP bind (UPPcoder: PORT is set by the platform; default 8000) ---
    try:
        cfg["host"] = _env_get(env, "HOST") or "127.0.0.1"
        cfg["port"] = int(_env_get(env, "PORT") or "8000")
        if not (0 < cfg["port"] < 65536):
            raise ValueError
    except ValueError:
        errors.append(f"PORT/HOST invalid: PORT={env.get('PORT', '<unset>')}")

    # --- chat id ---
    chat_raw = _env_get(env, "TG_ALERT_CHAT_ID") or "1379913858"
    if not re.fullmatch(r"-?\d+", chat_raw):
        errors.append(f"TG_ALERT_CHAT_ID must be an integer, got a non-integer value")
    cfg["alert_chat_id"] = int(chat_raw) if re.fullmatch(r"-?\d+", chat_raw) else 0

    # --- cadence knobs (defaults = production cadence) ---
    def _num(name, default, minimum, cast=int):
        raw = _env_get(env, name)
        if raw is None:
            return default
        try:
            v = cast(raw)
            if v < minimum:
                raise ValueError
            return v
        except ValueError:
            errors.append(f"{name} must be a number >= {minimum}")
            return default

    cfg["check_interval_s"] = _num("OCI_CHECK_INTERVAL_MIN", 30, 1) * 60
    cfg["signal_poll_s"] = _num("SIGNAL_POLL_SECONDS", 300, 1)
    cfg["tick_s"] = _num("SCHED_TICK_SECONDS", 20, 1)
    cfg["bot_poll_timeout"] = _num("BOT_POLL_TIMEOUT", 30, 5)
    cfg["bot_backoff_max"] = _num("BOT_BACKOFF_MAX", 60, 1)
    cfg["log_level"] = (_env_get(env, "LOG_LEVEL") or "INFO").upper()
    if cfg["log_level"] not in ("DEBUG", "INFO", "WARNING", "ERROR"):
        errors.append("LOG_LEVEL must be one of DEBUG INFO WARNING ERROR")

    # --- OCI accounts: all-or-nothing per account; account optional as a whole ---
    cfg["oci_accounts"] = {}
    for acct in ACCT_KEYS:
        up = acct.upper()
        names = {
            "user": f"OCI_{up}_USER_OCID",
            "fingerprint": f"OCI_{up}_FINGERPRINT",
            "private_key": f"OCI_{up}_PRIVATE_KEY",
            "region": f"OCI_{up}_REGION",
            "passphrase": f"OCI_{up}_PRIVATE_KEY_PASSPHRASE",
        }
        provided = {k: _env_get(env, n) is not None for k, n in names.items()}
        creds = {k: _env_get(env, n) for k, n in names.items()}
        if not any(provided[k] for k in ("user", "fingerprint", "private_key", "region")):
            continue  # account intentionally not configured
        need = ["user", "fingerprint", "private_key", "region"]
        absent = [names[k] for k in need if not provided[k]]
        if absent:
            errors.append(
                f"OCI account '{acct}' is half-configured; missing: "
                + ", ".join(absent)
                + " (set all four, or none, to disable the account)")
            continue
        acct_cfg = dict(OCI_ACCOUNTS[acct])
        acct_cfg.update({
            "key": acct,
            "user_ocid": creds["user"],
            "fingerprint": creds["fingerprint"],
            "region": creds["region"],
            "passphrase": creds["passphrase"] or "",
        })
        try:
            acct_cfg["private_key_pem"] = _decode_pem(
                creds["private_key"], names["private_key"])
        except ConfigError as e:
            errors.append(str(e))
            continue
        hc = _env_get(env, f"HC_PING_URL_{up}")
        if hc is not None and not hc.startswith("https://"):
            errors.append(f"HC_PING_URL_{up} must be an https:// URL")
        acct_cfg["hc_ping_url"] = hc
        cfg["oci_accounts"][acct] = acct_cfg

    cfg["watchdog_threshold_gb"] = _num("WATCHDOG_THRESHOLD_GB", 9216.0, 1, float)
    cfg["fail_alert_threshold"] = _num("WATCHDOG_FAIL_ALERT_THRESHOLD", 3, 1)

    # --- Aliyun (optional, enables /aliusage) ---
    ali_id = _env_get(env, "ALIYUN_ACCESS_KEY_ID")
    ali_secret = _env_get(env, "ALIYUN_ACCESS_KEY_SECRET")
    if (ali_id is None) != (ali_secret is None):
        errors.append(
            "ALIYUN_ACCESS_KEY_ID and ALIYUN_ACCESS_KEY_SECRET must be set "
            "together (or neither, to disable /aliusage)")
    cfg["aliyun"] = {
        "access_key_id": ali_id or "",
        "access_key_secret": ali_secret or "",
        "region": _env_get(env, "ALIYUN_REGION") or "cn-hongkong",
        "enabled": ali_id is not None and ali_secret is not None,
    }

    # --- vnstat SSH key (optional, enables /vnstat) ---
    cfg["vnstat_ssh_key_pem"] = None
    vk = _env_get(env, "VNSTAT_SSH_KEY")
    if vk is not None:
        if vk.startswith("-----BEGIN") or "\\n-----BEGIN" in vk:
            cfg["vnstat_ssh_key_pem"] = vk.replace("\\n", "\n")
        else:
            try:
                decoded = base64.b64decode(vk.strip(), validate=True).decode("utf-8")
                if "-----BEGIN" in decoded:
                    cfg["vnstat_ssh_key_pem"] = decoded
            except Exception:
                pass
        if cfg["vnstat_ssh_key_pem"] is None:
            errors.append(
                "VNSTAT_SSH_KEY: expected PEM text or base64(PEM) of the "
                "passphrase-less private key used for vnstat queries")
    cfg["ssh_available"] = shutil.which("ssh") is not None

    # --- secret registry for the log scrubber (names + values, never logged) ---
    secrets = [("TG_BOT_TOKEN", cfg["tg_bot_token"]),
               ("SIGNAL_SHARED_SECRET", cfg["signal_shared_secret"])]
    for acct, a in cfg["oci_accounts"].items():
        secrets.append((f"OCI_{acct.upper()}_PRIVATE_KEY", a.get("private_key_pem") or ""))
        secrets.append((f"OCI_{acct.upper()}_FINGERPRINT", a["fingerprint"]))
    if cfg["aliyun"]["enabled"]:
        secrets.append(("ALIYUN_ACCESS_KEY_ID", cfg["aliyun"]["access_key_id"]))
        secrets.append(("ALIYUN_ACCESS_KEY_SECRET", cfg["aliyun"]["access_key_secret"]))
    if cfg["vnstat_ssh_key_pem"]:
        secrets.append(("VNSTAT_SSH_KEY", cfg["vnstat_ssh_key_pem"]))
    for acct, a in cfg["oci_accounts"].items():
        if a.get("hc_ping_url"):
            secrets.append((f"HC_PING_URL_{acct.upper()}", a["hc_ping_url"]))
    cfg["secrets"] = [(n, v) for n, v in secrets if v]

    if errors:
        raise ConfigError("\n".join("- " + e for e in errors))
    return cfg


def data_paths(cfg):
    root = Path(cfg["data_dir"])
    return {
        "root": root,
        "signals": root / "signals",
        "state": root / "state",
        "keys": root / "keys",
    }
