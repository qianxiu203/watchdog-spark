#!/usr/bin/env python3
"""Alibaba Cloud (Aliyun) queries with pure-stdlib RPC V1 signing.

Adapted from the reference ali-query.py, which needed the aliyun SDK in a
separate venv subprocess; the Spark app signs RPC requests itself (HMAC-SHA1,
stdlib) and needs no SDK. Enabled only when ALIYUN_ACCESS_KEY_ID and
ALIYUN_ACCESS_KEY_SECRET are set; otherwise /aliusage is disabled.

Covers what ali-query.py did for the bot:
  - ListCdtInternetTraffic  (cdt.aliyuncs.com, 2021-08-13) -> month usage GB
  - DescribeInstances       (ecs.<region>.aliyuncs.com)   -> cdt-hk status

AK/SK never appear in error strings or logs.
"""

import base64
import hashlib
import hmac
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

BEIJING_TZ = timezone(timedelta(hours=8))
INSTANCE_NAME = "cdt-hk"


def percent_encode(value):
    """RFC3986 encoding with Aliyun's rules (~ left bare)."""
    return urllib.parse.quote(str(value), safe="-_.~")


def canonical_query(params):
    """Sorted, encoded k=v pairs joined by & (Aliyun canonicalization)."""
    items = sorted((percent_encode(k), percent_encode(v))
                   for k, v in params.items())
    return "&".join(f"{k}={v}" for k, v in items)


def string_to_sign(params, method="POST"):
    return method + "&" + percent_encode("/") + "&" + percent_encode(
        canonical_query(params))


def sign_params(params, access_key_secret):
    """Return the Signature for params (without it) as base64 HMAC-SHA1."""
    sts = string_to_sign(params)
    key = (access_key_secret + "&").encode("utf-8")
    return base64_hmac_sha1(key, sts)


def base64_hmac_sha1(key_bytes, text):
    digest = hmac.new(key_bytes, text.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def call_api(endpoint, version, action, params, access_key_id,
             access_key_secret, timeout=30):
    """POST an RPC call; returns parsed JSON. Raises AliyunApiError with the
    server's Code/Message when the API answers with an error (AK/SK never in
    the message)."""
    common = {
        "Action": action,
        "Version": version,
        "Format": "JSON",
        "AccessKeyId": access_key_id,
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": str(uuid.uuid4()),
        "Timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    all_params = {**common, **{k: str(v) for k, v in params.items()}}
    all_params["Signature"] = sign_params(all_params, access_key_secret)
    url = f"https://{endpoint}/"
    body = urllib.parse.urlencode(all_params).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read().decode("utf-8", errors="replace"))
        except Exception:
            err = {}
        raise AliyunApiError(
            e.code, str(err.get("Code") or f"HTTP {e.code}"),
            str(err.get("Message") or "")[:200]) from e
    except (urllib.error.URLError, OSError) as e:
        raise AliyunApiError(0, "NetworkError", str(e)[:150]) from e
    except ValueError as e:
        raise AliyunApiError(0, "BadResponse", str(e)[:150]) from e
    return data


class AliyunApiError(Exception):
    def __init__(self, http_code, code, message):
        super().__init__(f"aliyun api error: {code} ({http_code}): {message}")
        self.http_code = http_code
        self.code = code


def cdt_total_gb(ak, sk):
    """当月 CDT 国际流量总计（GB），与参考 ali-query.py 的算法一致。"""
    r = call_api("cdt.aliyuncs.com", "2021-08-13", "ListCdtInternetTraffic",
                 {}, ak, sk)
    details = r.get("TrafficDetails") or []
    return sum(float(d.get("Traffic") or 0) for d in details) / 1024**3


def cdt_instance_status(ak, sk, region):
    """DescribeInstances 过滤实例名 cdt-hk（与参考 ali-query.py 一致；
    实例 ID 不进输出）。"""
    lst = call_api("ecs." + region + ".aliyuncs.com", "2014-05-26",
                   "DescribeInstances",
                   {"RegionId": region, "InstanceName": INSTANCE_NAME,
                    "PageSize": 20}, ak, sk)
    out = []
    for i in ((lst.get("Instances") or {}).get("Instance") or []):
        if i.get("InstanceName") != INSTANCE_NAME:
            continue
        ips = ((i.get("PublicIpAddress") or {}).get("IpAddress") or [])
        out.append({
            "name": i.get("InstanceName") or INSTANCE_NAME,
            "status": i.get("Status") or "",
            "instance_type": i.get("InstanceType") or "",
            "public_ip": ips[0] if ips else "",
        })
    return out


def format_aliusage(usage_gb, instances):
    """把 /aliusage 的结果排成 TG 文本（实例名可出现，实例 ID 不出现）。"""
    month = datetime.now(BEIJING_TZ).strftime("%Y年%m月")
    lines = [f"📊 阿里云香港 CDT（{month}）", ""]
    emoji = "🔴" if usage_gb >= 180 else ("🟡" if usage_gb >= 160 else "🟢")
    lines.append(f"{emoji} 当月用量：<code>{usage_gb:.2f} GB</code> / 200 GB"
                 f"（预警 160GB，关机 180GB）")
    if not instances:
        lines.append("实例：未查询到 cdt-hk（可能已关机或无权限）")
    for i in instances:
        lines.append(f"实例 {i['name']}：{i['status'] or '未知'}"
                     + (f"（{i['public_ip']}）" if i["public_ip"] else ""))
    return "\n".join(lines)


def query_aliusage(ak, sk, region):
    usage_gb = cdt_total_gb(ak, sk)
    try:
        instances = cdt_instance_status(ak, sk, region)
    except AliyunApiError as e:
        logging.warning("aliyun DescribeInstances failed: %s", str(e)[:150])
        instances = []
    return usage_gb, instances
