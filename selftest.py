#!/usr/bin/env python3
"""Offline self-tests (no real secrets, no third-party calls, stdlib only).

Run: python3 selftest.py
Exits 0 when all checks pass, 1 otherwise. Each check is numbered T01..T15;
results print as PASS/FAIL lines for the delivery report.

Network-touching behaviour (Telegram 401 backoff, /signal auth, scheduler
ticks inside the running app) is exercised separately by the integration test
script; see WATCHDOG_SPARK_REPORT.md.
"""

import base64
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import aliyun
import config
import logutil
import oci as oci_mod
import scheduler as scheduler_mod
import signals as signals_mod
import state as state_store
import vnstat as vnstat_mod
import watchdog

RESULTS = []


def check(tid, name, fn):
    try:
        fn()
        RESULTS.append((tid, name, "PASS", ""))
        print(f"PASS {tid} {name}")
        return True
    except Exception as e:
        RESULTS.append((tid, name, "FAIL", f"{type(e).__name__}: {e}"))
        print(f"FAIL {tid} {name}: {type(e).__name__}: {e}")
        return False


def expect(cond, message="condition failed"):
    if not cond:
        raise AssertionError(message)


# ---------------------------------------------------------------- T01 signals
def t01_signal_messages():
    msgs = signals_mod.SIGNAL_MESSAGES
    expect(len(msgs) == 15, f"expected 15 fixed texts, got {len(msgs)}")
    expect("160GB" in msgs["cdt-warn"], "cdt warn must mention 160GB")
    expect("180GB" in msgs["cdt-critical"], "cdt critical must mention 180GB")
    for h in ("ash01", "ash02"):
        expect("4TB" in msgs[f"{h}-warn"], f"{h} warn must mention 4TB")
        expect("4.5TB" in msgs[f"{h}-critical"], f"{h} critical must mention 4.5TB")
        expect("账号共享 10TB，本机临界 4.5TB" in msgs[f"{h}-warn"],
               f"{h} warn must carry the shared-account suffix")
    for h in ("tok02", "sg01"):
        expect("8TB" in msgs[f"{h}-warn"], f"{h} warn must mention 8TB")
        expect("9TB" in msgs[f"{h}-critical"], f"{h} critical must mention 9TB")
        expect("账号 10TB，本机临界 9TB" in msgs[f"{h}-warn"],
               f"{h} warn must carry the single-account suffix")


# ------------------------------------------------------------- T02 vnstat parse
def t02_vnstat_parse():
    now = datetime(2026, 11, 20, tzinfo=timezone.utc)
    month_entry = {"date": {"year": 2026, "month": 11}, "rx": 1024**3, "tx": 3 * 1024**3}
    payload = {"interfaces": [
        {"name": "docker0", "traffic": {"month": [month_entry]}},
        {"name": "ens3", "traffic": {"month": [month_entry]}},
    ]}
    gb = vnstat_mod.parse_vnstat_month_gb(payload, now=now, interface="ens3")
    expect(abs(gb - 3.0) < 1e-9, f"ens3 month tx should be 3.0 GB, got {gb}")
    gb0 = vnstat_mod.parse_vnstat_month_gb(payload, now=now)
    expect(abs(gb0 - 3.0) < 1e-9, "no interface -> interfaces[0]")
    expect(vnstat_mod.parse_vnstat_month_gb(payload, now=now, interface="ens9") == 0.0,
           "missing interface -> 0.0")
    expect(vnstat_mod.parse_vnstat_month_gb({"nonsense": 1}, now=now) == 0.0,
           "malformed payload -> 0.0")
    other_month = {"date": {"year": 2026, "month": 10}, "rx": 999, "tx": 999}
    payload2 = {"interfaces": [{"name": "ens3", "traffic": {"month": [other_month]}}]}
    expect(vnstat_mod.parse_vnstat_month_gb(payload2, now=now, interface="ens3") == 0.0,
           "other month -> 0.0")


# ------------------------------------------------------------- T03 emoji/bar
def t03_format_basics():
    ash = vnstat_mod.VNSTAT_HOSTS["ash01"]
    import bot as bot_mod
    expect(bot_mod.format_emoji(4095.9, ash) == "🟢", "below warn -> green")
    expect(bot_mod.format_emoji(4096.0, ash) == "🟡", "at warn -> yellow")
    expect(bot_mod.format_emoji(4608.0, ash) == "🔴", "at threshold -> red")
    bar = bot_mod.format_bar(100.0, 200.0)
    expect(bar == "▓" * 5 + "░" * 5, f"50% bar wrong: {bar!r}")
    expect(bot_mod.format_bar(0.0, 0.0) == "░" * 10, "zero base bar")


# ------------------------------------------------------- T04 rich formatting
def t04_rich_formats():
    import bot as bot_mod
    now = datetime(2026, 11, 20, tzinfo=timezone(timedelta(hours=8)))
    txt = bot_mod.format_vnstat_usage("ash01", 1000.0, now=now)
    expect("账号共享 10TB（本机临界 4.5TB）" in txt, "oracle shared reply label")
    expect("<code>1000.00 GB</code>" in txt, "gb in code tag")
    sg_txt = bot_mod.format_vnstat_usage("sg01", 1000.0, now=now)
    expect("账号 10TB（本机临界 9TB）" in sg_txt, "oracle single-account reply label")
    cdt = bot_mod.format_vnstat_usage("cdt", 50.0, now=now)
    expect("<code>200 GB</code>" in cdt, "cdt limit label")
    expect("<code>200 GB</code>" in cdt, "cdt limit label")
    results = {k: {"gb": 100.0, "error": None} for k in vnstat_mod.VNSTAT_HOST_ORDER}
    results["ash02"] = {"gb": None, "error": "timeout"}
    all_txt = bot_mod.format_vnstat_all(results, now=datetime(2026, 11, 20))
    expect("阿什本-02：查询超时/失败" in all_txt, "failed host marked")
    expect("🟢 4 台 | 🟡 0 台 | 🔴 0 台" in all_txt, "summary counts")


# ------------------------------------------------------------ T05 aliyun sign
def t05_aliyun_sign():
    params = {
        "Action": "DescribeInstances", "Version": "2014-05-26",
        "Format": "JSON", "AccessKeyId": "stubid",
        "SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0",
        "SignatureNonce": "9e0b7f0e-8c1a-4e6f-9f3a-2b7d1c5a4e10",
        "Timestamp": "2026-11-14T00:00:00Z", "RegionId": "cn-hongkong",
    }
    sts = aliyun.string_to_sign(params)
    expect(sts.startswith("POST&%2F&"), "string to sign prefix")
    # independent implementation: openssl HMAC-SHA1 must match python hmac
    secret = "stubsecret"
    proc = subprocess.run(
        ["openssl", "dgst", "-sha1", "-hmac", secret + "&", "-binary"],
        input=sts.encode(), capture_output=True, timeout=10)
    expect(proc.returncode == 0, "openssl dgst failed")
    expected = base64.b64encode(proc.stdout).decode()
    got = aliyun.sign_params(params, secret)
    expect(got == expected, f"signature mismatch: python={got} openssl={expected}")
    # determinism
    expect(got == aliyun.sign_params(params, secret), "signature deterministic")


# ------------------------------------------------------------ T06 OCI string
def t06_oci_signing_string():
    ss = oci_mod.build_signing_string(
        "GET", "/20160918/instances/ocid1.x?foo=bar", "iaas.us-ashburn-1.oci.oraclecloud.com",
        "Sat, 14 Nov 2026 00:00:00 GMT")
    expect(ss == "date: Sat, 14 Nov 2026 00:00:00 GMT\n"
                 "(request-target): get /20160918/instances/ocid1.x?foo=bar\n"
                 "host: iaas.us-ashburn-1.oci.oraclecloud.com",
           f"GET signing string mismatch:\n{ss}")
    ss2 = oci_mod.build_signing_string(
        "POST", "/20200107/usage", "h", "d", "application/json", "18", "abc123")
    expect(ss2.splitlines()[3] == "x-content-sha256: abc123", "POST sha header line")
    auth = oci_mod.build_authorization(
        "tenancy/user/fp", "sig==", ["date", "(request-target)", "host"])
    expect('keyId="tenancy/user/fp"' in auth and 'algorithm="rsa-sha256"' in auth
           and 'headers="date (request-target) host"' in auth
           and 'signature="sig=="' in auth and 'version="1"' in auth,
           f"authorization header malformed: {auth}")


# ------------------------------------------------------- T07 OCI sign/verify
def t07_oci_sign_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        key_pem = subprocess.run(["openssl", "genrsa", "2048"],
                                 capture_output=True, timeout=30).stdout
        expect(b"BEGIN" in key_pem, "key generation failed")
        pub_pem = subprocess.run(
            ["openssl", "rsa", "-pubout"], input=key_pem,
            capture_output=True, timeout=30).stdout
        signer = oci_mod.OpensslSigner(key_pem.decode(), "", tmp, "selftest")
        data = b"date: Sat, 14 Nov 2026 00:00:00 GMT\n(request-target): get /x\nhost: h"
        sig = signer.sign(data)
        sig_path = Path(tmp) / "sig.bin"
        sig_path.write_bytes(sig)
        pub_path = Path(tmp) / "pub.pem"
        pub_path.write_bytes(pub_pem)
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub_path),
             "-signature", str(sig_path)], input=data,
            capture_output=True, timeout=10)
        expect(proc.returncode == 0 and b"Verified OK" in proc.stdout,
               f"verify failed: {proc.stderr[:200]}")
        # a tampered payload must fail verification
        proc2 = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub_path),
             "-signature", str(sig_path)], input=data + b"x",
            capture_output=True, timeout=10)
        expect(proc2.returncode != 0, "tampered payload verified -- impossible")


# ------------------------------------------------------------- T08 scheduling
def t08_schedule_math():
    nxt = scheduler_mod.next_anchored(1000000000, 1800, 600)
    expect(nxt == 1000000000 + 1800 - ((1000000000 - 600) % 1800),
           f"anchored next wrong: {nxt}")
    expect(nxt % 1800 == 600, "offset preserved")
    d1_0400 = datetime(2026, 12, 1, 0, 4, tzinfo=timezone.utc)
    d1_0500 = datetime(2026, 12, 1, 0, 5, tzinfo=timezone.utc)
    d1_0900 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    d2 = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)
    expect(not watchdog.restart_due(d1_0400, 5, ""), "day1 00:04 must not be due")
    expect(watchdog.restart_due(d1_0500, 5, ""), "day1 00:05 must be due")
    expect(watchdog.restart_due(d1_0900, 5, ""), "day1 catch-up must be due")
    expect(not watchdog.restart_due(d1_0900, 5, "2026-12"), "marker blocks rerun")
    expect(not watchdog.restart_due(d2, 5, ""), "day2 not due")
    jan1 = datetime(2027, 1, 1, 0, 10, tzinfo=timezone.utc)
    expect(watchdog.restart_due(jan1, 5, "2026-12"), "next month due again")


# ------------------------------------------------------------- T09 heartbeat
def t09_heartbeat():
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{port}/hc-uuid-not-a-real-check"
        expect(watchdog.ping_hc(url) is True, "ping should succeed")
        expect(watchdog.ping_hc(url, fail=True) is True, "fail ping should succeed")
        expect(hits[0] == "/hc-uuid-not-a-real-check", "plain GET path")
        expect(hits[1] == "/hc-uuid-not-a-real-check/fail", "fail suffix path")
    finally:
        srv.shutdown()


# ------------------------------------------------------------ T10 signal store
def t10_signal_store():
    with tempfile.TemporaryDirectory() as tmp:
        store = signals_mod.SignalStore(Path(tmp) / "signals")
        expect(store.queue("sg01", "critical") == "queued", "first queue")
        expect(store.queue("sg01", "critical") == "already_pending",
               "duplicate queue")
        expect(store.pending() == ["sg01-critical"], "pending list")
        for bad in (("nope", "warn"), ("sg01", "info"), ("", "warn")):
            try:
                store.queue(*bad)
                raise AssertionError(f"queue({bad}) should raise")
            except ValueError:
                pass
        # successful send deletes the flag
        orig = signals_mod.send_plain
        signals_mod.send_plain = lambda *a, **k: True
        try:
            handled, ok = store.poll_once("token", 1)
        finally:
            signals_mod.send_plain = orig
        expect((handled, ok) == (1, 1), f"poll outcome {handled},{ok}")
        expect(store.pending() == [], "flag removed after send")
        # failed send keeps the flag
        store.queue("cdt", "warn")
        signals_mod.send_plain = lambda *a, **k: False
        try:
            handled, ok = store.poll_once("token", 1)
        finally:
            signals_mod.send_plain = orig
        expect((handled, ok) == (1, 0), f"failed poll outcome {handled},{ok}")
        expect(store.pending() == ["cdt-warn"], "flag kept after failed send")


# ------------------------------------------------------------ T11 config build
def t11_config_build():
    # missing required
    try:
        config.build(env={})
        raise AssertionError("empty env must fail")
    except config.ConfigError as e:
        expect("TG_BOT_TOKEN" in str(e) and "SIGNAL_SHARED_SECRET" in str(e),
               f"error must name both required vars: {e}")
    # weak secret
    base = {"TG_BOT_TOKEN": "stub-token", "SIGNAL_SHARED_SECRET": "short"}
    try:
        config.build(env=base)
        raise AssertionError("short secret must fail")
    except config.ConfigError as e:
        expect("at least 16" in str(e), f"weak secret message: {e}")
    # half-configured OCI
    env = dict(base, SIGNAL_SHARED_SECRET="stub-secret-0123456789",
               OCI_TOKYO_USER_OCID="ocid1.user.oc1..stub")
    try:
        config.build(env=env)
        raise AssertionError("half OCI config must fail")
    except config.ConfigError as e:
        expect("OCI_TOKYO_FINGERPRINT" in str(e), f"must name missing OCI vars: {e}")
    # bad PORT
    env2 = dict(env, OCI_TOKYO_USER_OCID=None)
    del env2["OCI_TOKYO_USER_OCID"]
    env2["PORT"] = "abc"
    try:
        config.build(env=env2)
        raise AssertionError("bad PORT must fail")
    except config.ConfigError as e:
        expect("PORT" in str(e), "error must mention PORT")
    # full stub config passes
    ok_env = {
        "TG_BOT_TOKEN": "stub-token-value-not-real",
        "SIGNAL_SHARED_SECRET": "stub-secret-0123456789",
        "PORT": "8000",
    }
    cfg = config.build(env=ok_env)
    expect(cfg["port"] == 8000 and cfg["host"] == "127.0.0.1", "bind defaults")
    expect(cfg["alert_chat_id"] == 1379913858, "chat id default preserved")
    expect(cfg["oci_accounts"] == {}, "no OCI accounts configured")
    expect(cfg["signal_poll_s"] == 300 and cfg["check_interval_s"] == 1800,
           "production cadence defaults")
    expect(cfg["secrets"], "secret registry populated")
    # full OCI account config
    env3 = dict(ok_env, OCI_ASHBURN_USER_OCID="ocid1.user.oc1..stub",
                OCI_ASHBURN_FINGERPRINT="aa:bb", OCI_ASHBURN_REGION="us-ashburn-1")
    pem = subprocess.run(["openssl", "genrsa", "2048"], capture_output=True,
                         timeout=30).stdout.decode()
    import base64 as b64mod
    env3["OCI_ASHBURN_PRIVATE_KEY"] = b64mod.b64encode(pem.encode()).decode()
    cfg3 = config.build(env=env3)
    expect("ashburn" in cfg3["oci_accounts"], "base64 PEM accepted")
    expect("BEGIN" in cfg3["oci_accounts"]["ashburn"]["private_key_pem"],
           "PEM decoded from base64")
    # aliyun half config
    env4 = dict(ok_env, ALIYUN_ACCESS_KEY_ID="stubid")
    try:
        config.build(env=env4)
        raise AssertionError("half aliyun config must fail")
    except config.ConfigError as e:
        expect("ALIYUN_ACCESS_KEY_SECRET" in str(e), "error names aliyun secret")


# ------------------------------------------------------------ T12 dotenv
def t12_dotenv():
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / ".env"
        p.write_text("# comment\nA=1\nB = spaced value\nQUOTED='x y'\n",
                     encoding="utf-8")
        env = {"A": "existing"}
        loaded = config.load_dotenv(tmp, env=env, strict_perms=False)
        expect(loaded == ["B", "QUOTED"], f"loaded {loaded}")
        expect(env["A"] == "existing", "existing env wins")
        expect(env["B"] == "spaced value" and env["QUOTED"] == "x y", "values parsed")
        # malformed variable name fails the whole file (fail-closed)
        p.write_text("A=1\nBAD NAME=3\n", encoding="utf-8")
        try:
            config.load_dotenv(tmp, env={}, strict_perms=False)
            raise AssertionError("invalid variable name must raise")
        except config.ConfigError as e:
            expect("invalid variable name" in str(e), f"error: {e}")
        # overly open permissions are rejected in strict mode
        p.write_text("K=v\n", encoding="utf-8")
        os.chmod(p, 0o644)
        try:
            config.load_dotenv(tmp, env={}, strict_perms=True)
            raise AssertionError("open perms must raise")
        except config.ConfigError as e:
            expect("chmod 600" in str(e), f"perm message: {e}")


# ------------------------------------------------------------ T13 scrubber
def t13_scrubber():
    sc = logutil.SecretScrubber([("TG_BOT_TOKEN", "stub-secret-value-99887766")])
    expect(sc.scrub("token=stub-secret-value-99887766 rest") == "token=[REDACTED] rest",
           "secret replaced")
    expect(sc.scrub("clean line") == "clean line", "clean line untouched")
    records = []
    h = logging.Handler()
    h.emit = lambda r: records.append(r.getMessage())
    h.addFilter(sc)
    log = logging.getLogger("selftest-scrub")
    log.addHandler(h)
    log.setLevel(logging.INFO)
    log.info("posting with token stub-secret-value-99887766 done")
    expect(records and records[0] == "posting with token [REDACTED] done",
           f"log record not scrubbed: {records}")
    log.removeHandler(h)


# ------------------------------------------------------------ T14 fail gate
def t14_fail_gate():
    """连续失败闸门（全 mock，不触真实 OCI/TG/healthchecks）：
    低于阈值静默、第 3 次发 /fail + TG（每次连击一次）、成功清零、
    计数经 state.py 落盘可在重启（重新读文件）后继续计数。"""
    hits = []   # healthchecks GET paths seen
    sent = []   # TG alert texts

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_a):
            pass

    class FakeClient:
        def __init__(self, fail):
            self.fail = fail

        def get_monthly_vcn_gb(self):
            if self.fail:
                raise RuntimeError("stub-vcn-error")
            return 100.0

    srv = HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    orig_send = watchdog.tg_client.send_plain
    watchdog.tg_client.send_plain = lambda token, chat_id, text: sent.append(text) or True
    cfg = {"tg_bot_token": "stub-token", "alert_chat_id": 1,
           "watchdog_threshold_gb": 9216.0, "fail_alert_threshold": 3}
    account = {"key": "stub", "display_name": "斯达布",
               "hc_ping_url": f"http://127.0.0.1:{port}/hc-stub-uuid"}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            sf = Path(tmp) / "failgate-stub.json"

            def check_once(fail):
                watchdog.run_oci_check(cfg, FakeClient(fail), account,
                                       hc_ping=True, fail_state_file=sf)

            check_once(True)    # 失败 1 次
            check_once(True)    # 失败 2 次
            expect(sent == [], "1-2 consecutive failures must stay silent")
            expect(hits == [], "no /fail ping below threshold")
            expect(state_store.load_state(sf, {})["consecutive_failures"] == 2,
                   "counter persisted at 2")
            check_once(True)    # 第 3 次失败 -> 闸门打开
            expect(len(sent) == 1, "3rd failure must alert exactly once")
            expect("看门狗检查失败" in sent[0], "alert text preserved")
            expect("连续失败：3 次" in sent[0], "streak length noted in alert")
            expect(hits == ["/hc-stub-uuid/fail"], "/fail ping on 3rd failure")
            check_once(True)    # 第 4 次，同一连击 -> 不重复告警
            expect(len(sent) == 1 and hits == ["/hc-stub-uuid/fail"],
                   "no repeated alert within one streak")
            check_once(False)   # 成功 -> 计数清零 + 正常心跳
            expect(hits == ["/hc-stub-uuid/fail", "/hc-stub-uuid"],
                   "success sends the plain heartbeat")
            expect(state_store.load_state(sf, {})["consecutive_failures"] == 0,
                   "success resets the persisted counter")
            check_once(True)    # 新一轮失败 -> 从 1 重新数，仍静默
            expect(len(sent) == 1 and hits[-1] == "/hc-stub-uuid",
                   "new streak below threshold stays silent")
            expect(state_store.load_state(sf, {})["consecutive_failures"] == 1,
                   "new streak counts from 1")
            # 重启韧性：磁盘上已计数 2（模拟重启后重新读文件），再失败 1 次
            # 即达到阈值
            state_store.save_state(sf, {"consecutive_failures": 2})
            check_once(True)
            expect(len(sent) == 2 and hits[-1] == "/hc-stub-uuid/fail",
                   "persisted count survives restart and opens the gate")
            expect("连续失败：3 次" in sent[1],
                   "streak length counted across restart")
    finally:
        watchdog.tg_client.send_plain = orig_send
        srv.shutdown()


# --------------------------------------------------- T15 fail-gate threshold
def t15_fail_gate_config():
    """阈值经 config.py 可配（WATCHDOG_FAIL_ALERT_THRESHOLD），默认 3。"""
    env = {"TG_BOT_TOKEN": "stub-token",
           "SIGNAL_SHARED_SECRET": "stub-secret-0123456789"}
    cfg = config.build(env=dict(env))
    expect(cfg["fail_alert_threshold"] == 3, "default fail-gate threshold is 3")
    cfg5 = config.build(env=dict(env, WATCHDOG_FAIL_ALERT_THRESHOLD="5"))
    expect(cfg5["fail_alert_threshold"] == 5, "env override accepted")
    for bad in ("0", "-1", "x"):
        try:
            config.build(env=dict(env, WATCHDOG_FAIL_ALERT_THRESHOLD=bad))
            raise AssertionError(f"threshold {bad!r} must fail")
        except config.ConfigError as e:
            expect("WATCHDOG_FAIL_ALERT_THRESHOLD" in str(e),
                   f"error names the var: {e}")


def run():
    print(f"selftest start {datetime.now(timezone.utc).isoformat()}")
    checks = [
        ("T01", "signal message map (15 texts, thresholds)", t01_signal_messages),
        ("T02", "vnstat month parse + interface selection", t02_vnstat_parse),
        ("T03", "emoji/bar boundaries (4TB/4.5TB)", t03_format_basics),
        ("T04", "rich HTML formats (single + all)", t04_rich_formats),
        ("T05", "aliyun RPC signature vs openssl HMAC", t05_aliyun_sign),
        ("T06", "OCI signing string + authorization header", t06_oci_signing_string),
        ("T07", "OCI RSA sign/verify roundtrip via openssl", t07_oci_sign_roundtrip),
        ("T08", "scheduler anchored cadence + monthly restart due", t08_schedule_math),
        ("T09", "healthchecks heartbeat GET incl. /fail suffix", t09_heartbeat),
        ("T10", "signal store queue/dup/invalid + poll retry semantics", t10_signal_store),
        ("T11", "config validation (required, partial, bad PORT)", t11_config_build),
        ("T12", ".env loader (no override, perms)", t12_dotenv),
        ("T13", "log secret scrubber", t13_scrubber),
        ("T14", "fail gate: silent below threshold, /fail+TG at 3, success resets, count persists", t14_fail_gate),
        ("T15", "fail-gate threshold config (default 3, env override, validation)", t15_fail_gate_config),
    ]
    failed = 0
    for tid, name, fn in checks:
        if not check(tid, name, fn):
            failed += 1
    print(f"selftest done: {len(checks) - failed}/{len(checks)} passed, "
          f"{failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(run())
