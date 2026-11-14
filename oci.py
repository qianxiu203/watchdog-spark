#!/usr/bin/env python3
"""OCI REST client with request signing (stdlib + one signing backend).

Replaces the reference implementation's OCI CLI subprocess: the same calls
(Usage API monthly summary, instance get/stop/start) are made directly over
HTTPS with OCI's API-key request signing
(https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequest.htm).

Signing backend, chosen automatically:
  1. `cryptography` (if installed)  -- in-memory, key never touches disk
  2. `openssl` CLI (present on virtually all images) -- PEM materialized to
     DATA_DIR/keys/<account>.pem with 0600 (the reference system kept OCI key
     files on disk too; note nightly stack backups include that file)

If neither backend is available, OCI checks for that account are disabled with
a clear startup log (the rest of the app keeps working). Credential values
never appear in error strings or logs.
"""

import base64
import hashlib
import json
import logging
import os
import subprocess
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from email.utils import formatdate
from pathlib import Path

SIGN_TIMEOUT_S = 10


class OciError(Exception):
    pass


class OciUnavailable(Exception):
    """No signing backend usable (cryptography missing and no openssl CLI)."""


def _b64(data):
    return base64.b64encode(data).decode("ascii")


class CryptoSigner:
    """Signs with the `cryptography` package; key stays in memory."""

    def __init__(self, pem, passphrase=""):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        self._hashes = hashes
        self._padding = padding
        self._key = serialization.load_pem_private_key(
            pem.encode("utf-8"),
            password=passphrase.encode("utf-8") if passphrase else None)

    def sign(self, data):
        return self._key.sign(data, self._padding.PKCS1v15(),
                              self._hashes.SHA256())


class OpensslSigner:
    """Signs via the openssl CLI; PEM materialized to a 0600 file."""

    def __init__(self, pem, passphrase, keys_dir, name):
        if passphrase:
            raise OciUnavailable(
                "openssl CLI backend cannot handle passphrase-protected keys; "
                "install the cryptography package for that account")
        self.keys_dir = Path(keys_dir)
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.keys_dir, 0o700)
        key_path = self.keys_dir / f"{name}.pem"
        data = pem if pem.endswith("\n") else pem + "\n"
        if not (key_path.exists() and key_path.read_text(encoding="utf-8") == data):
            fd, tmp = tempfile.mkstemp(dir=str(self.keys_dir), suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(data)
                os.chmod(tmp, 0o600)
                os.replace(tmp, key_path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        os.chmod(key_path, 0o600)
        self.key_path = str(key_path)

    def sign(self, data):
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.key_path],
            input=data, capture_output=True, timeout=SIGN_TIMEOUT_S)
        if result.returncode != 0:
            raise OciError(
                "openssl signing failed: " + result.stderr.decode(errors="replace")[:150])
        return result.stdout


def make_signer(account, keys_dir):
    """Return a signer for the account, or raise OciUnavailable."""
    try:
        import cryptography  # noqa: F401
        return CryptoSigner(account["private_key_pem"], account.get("passphrase", ""))
    except ImportError:
        pass
    if not shutil_which("openssl"):
        raise OciUnavailable(
            "no OCI signing backend: the cryptography package is not installed "
            "and no openssl CLI in PATH")
    return OpensslSigner(account["private_key_pem"], account.get("passphrase", ""),
                         keys_dir, account["key"])


def shutil_which(name):
    import shutil
    return shutil.which(name)


def build_signing_string(method, path_with_query, host, date_header,
                         content_type=None, content_length=None,
                         content_sha256=None):
    """The exact signing string per OCI signing spec."""
    parts = [
        f"date: {date_header}",
        f"(request-target): {method.lower()} {path_with_query}",
        f"host: {host}",
    ]
    if content_sha256 is not None:
        parts.append(f"x-content-sha256: {content_sha256}")
    if content_type is not None:
        parts.append(f"content-type: {content_type}")
    if content_length is not None:
        parts.append(f"content-length: {content_length}")
    return "\n".join(parts)


def build_authorization(key_id, signature_b64, header_names):
    return ('Signature version="1",keyId="' + key_id
            + '",algorithm="rsa-sha256",headers="'
            + " ".join(header_names) + '",signature="' + signature_b64 + '"')


class OciClient:
    """One client per OCI account. service: 'iaas' or 'usageapi'."""

    def __init__(self, account, keys_dir):
        self.account = account
        self.signer = make_signer(account, keys_dir)
        self.key_id = (account["tenancy_ocid"] + "/" + account["user_ocid"]
                       + "/" + account["fingerprint"])

    def request(self, service, method, path, query=None, body=None,
                timeout=60):
        region = self.account["region"]
        host = f"{service}.{region}.oci.oraclecloud.com"
        path_with_query = path
        if query:
            path_with_query += "?" + urllib.parse.urlencode(query)
        date_header = formatdate(usegmt=True)
        headers = {"date": date_header, "host": host}
        header_names = ["date", "(request-target)", "host"]
        body_bytes = None
        content_type = None
        if body is not None:
            body_bytes = json.dumps(body).encode("utf-8")
            content_type = "application/json"
            sha = _b64(hashlib.sha256(body_bytes).digest())
            headers["x-content-sha256"] = sha
            headers["content-type"] = content_type
            headers["content-length"] = str(len(body_bytes))
            header_names += ["x-content-sha256", "content-type", "content-length"]
        signing_string = build_signing_string(
            method, path_with_query, host, date_header, content_type,
            str(len(body_bytes)) if body_bytes is not None else None,
            headers.get("x-content-sha256"))
        signature_b64 = _b64(self.signer.sign(signing_string.encode("utf-8")))
        headers["Authorization"] = build_authorization(
            self.key_id, signature_b64, header_names)
        url = f"https://{host}{path_with_query}"
        req = urllib.request.Request(url, data=body_bytes, headers=headers,
                                     method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:200]
            raise OciError(f"{service} {method} {path}: HTTP {e.code}: {detail}") from e
        except (urllib.error.URLError, OSError) as e:
            raise OciError(f"{service} {method} {path}: network error: {str(e)[:150]}") from e
        if not payload:
            return {}
        try:
            return json.loads(payload)
        except ValueError as e:
            raise OciError(f"{service} {method} {path}: bad JSON response") from e

    # --- usage API ---
    def get_monthly_vcn_gb(self, now=None):
        """当月 VCN 服务用量（GB），与参考 get_monthly_vcn_gb 相同的查询与取值。"""
        from datetime import datetime, timezone
        now = now or datetime.now(timezone.utc)
        month_start = now.strftime("%Y-%m-01T00:00:00.000Z")
        if now.month == 12:
            next_month = f"{now.year + 1}-01-01T00:00:00.000Z"
        else:
            next_month = f"{now.year}-{now.month + 1:02d}-01T00:00:00.000Z"
        data = self.request("usageapi", "POST", "/20200107/usage", body={
            "tenantId": self.account["tenancy_ocid"],
            "timeUsageStarted": month_start,
            "timeUsageEnded": next_month,
            "granularity": "MONTHLY",
            "groupBy": ["service"],
        })
        items = (data.get("items") or [])
        for item in items:
            if item.get("service") == "Virtual Cloud Network":
                qty = float(item.get("computedQuantity")
                            or item.get("computed-quantity") or 0)
                logging.info("VCN usage this month: %.2f GB", qty)
                return qty
        logging.info("VCN service not in usage items (no network usage recorded yet)")
        return 0.0

    # --- compute ---
    def get_instance_state(self, ocid):
        data = self.request("iaas", "GET", f"/20160918/instances/{ocid}")
        data = data.get("data") or {}
        return data.get("lifecycleState") or data.get("lifecycle-state") or ""

    def instance_action(self, ocid, action):
        self.request("iaas", "POST",
                     f"/20160918/instances/{ocid}/actions/{action}", body={})

    def stop_instance(self, ocid):
        self.instance_action(ocid, "STOP")
        logging.info("STOP issued for instance %s", ocid)

    def start_instance(self, ocid):
        self.instance_action(ocid, "START")
        logging.info("START issued for instance %s", ocid)
