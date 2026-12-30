# SPDX-License-Identifier: BUSL-1.1
import json
import os
import re
import subprocess
import sys
import unicodedata

# ScanRequestSchema and MAX_INTERNAL_BATCH_BODY_BYTES in the Worker.
MAX_PORTFOLIO_DOMAINS = 10_000
MAX_SCAN_BYTES = 256 * 1024
DOT_SEPARATORS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def unique_domains(domains):
    """Match sanitizeDomain for valid labels without hiding Unicode from server validation."""
    targets = {}
    for raw in domains:
        if not isinstance(raw, str) or not raw.strip():
            raise ScanFailure("Invalid domain")
        if any(unicodedata.category(c).startswith("C") or unicodedata.category(c) in ("Zl", "Zp") for c in raw):
            raise ScanFailure("Invalid domain")
        # punycode.toASCII recognises the three alternate DNS label separators.
        domain = unicodedata.normalize("NFC", raw.strip()).lower().translate(DOT_SEPARATORS)
        if domain.endswith("."):
            domain = domain[:-1]
        if not all(domain.split(".")):
            raise ScanFailure("Invalid domain: empty label")
        # Python's IDNA codec additionally maps characters such as sharp s to ss.
        key = ".".join(label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")
                       for label in domain.split("."))
        targets.setdefault(key, domain)
    return list(targets.values())


def require_env(name: str) -> str:
    value = os.getenv(name)
    if not value or not value.strip():
        raise SystemExit(f"Missing required environment variable: {name}")
    return value


def positive_limit(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        raise SystemExit(f"{name} must be a positive integer") from None
    if value < 1:
        raise SystemExit(f"{name} must be a positive integer")
    return value


class ScanFailure(SystemExit):
    def __init__(self, message: str, completed: int = 0):
        super().__init__(message)
        self.completed = completed


def post_scan(base_url: str, tenant_id: str, key: str, payload: dict) -> str:
    if not isinstance(payload, dict) or ("domains" in payload) == ("domain_ids" in payload):
        raise ScanFailure("Supply exactly one explicit batch selector")
    selector = "domains" if "domains" in payload else "domain_ids"
    if not isinstance(payload[selector], list):
        raise ScanFailure("Invalid domain list")
    payload = {**payload, selector: unique_domains(payload[selector])}
    expected = len(payload[selector])
    if not expected:
        raise ScanFailure("No domains to scan")
    if expected > MAX_PORTFOLIO_DOMAINS:
        raise ScanFailure(f"Scan exceeds {MAX_PORTFOLIO_DOMAINS} domains; reduce the scan limit")
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", tenant_id):
        raise ScanFailure("Invalid BV_TENANT_ID")
    mode = payload.get("mode", "sync" if expected <= 50 else "queue")
    if mode not in ("sync", "queue"):
        raise ScanFailure("Invalid batch mode")
    body = json.dumps(payload, separators=(",", ":"))
    if len(body.encode("utf-8")) > MAX_SCAN_BYTES:
        raise ScanFailure(f"Scan exceeds {MAX_SCAN_BYTES} bytes; reduce the scan limit")
    cmd = [
        "curl", "--silent", "--show-error", "--fail-with-body",
        f"{base_url}/internal/tenants/scan",
        "-H", f"X-Tenant: {tenant_id}",
        "-H", f"X-Tenant-Scope: {tenant_id}",
        "-H", f"Authorization: Bearer {key}",
        "-H", "Content-Type: application/json",
        "--data-binary", "@-",
    ]
    try:
        response = subprocess.check_output(cmd, input=body, text=True)
    except subprocess.CalledProcessError as error:
        # The command contains the bearer token. Never print its traceback.
        raise ScanFailure(f"Tenant scan failed (curl exit {error.returncode})") from None

    try:
        result = json.loads(response)
    except ValueError:
        raise ScanFailure("Invalid tenant scan response") from None
    if not isinstance(result, dict):
        raise ScanFailure("Invalid tenant scan response")
    sync = mode == "sync"
    field = "completed" if sync else "queued"
    total = result.get("total")
    done = result.get(field)
    errors = result.get("errored", None if sync else 0)
    outside = result.get("not_in_portfolio", [])
    if (any(type(n) is not int or n < 0 for n in (total, done, errors))
            or not isinstance(outside, list) or done + errors > total or total > expected):
        raise ScanFailure("Invalid tenant scan counts")
    if done != expected or errors or outside:
        raise ScanFailure(
            f"Incomplete tenant scan: {field}={done}/{expected}, errored={errors}, not_in_portfolio={len(outside)}",
            completed=done if sync else 0,
        )
    return response


def dispatch_files(paths):
    base_url = require_env("BV_TENANT_SCAN_BASE_URL").rstrip("/")
    tenant_id = require_env("BV_TENANT_ID")
    key = require_env("BV_MCP_TENANT_KEY")
    for filename in paths:
        print(f"Dispatching {filename}...", flush=True)
        try:
            with open(filename, encoding="utf-8") as batch:
                payload = json.load(batch)
        except (OSError, ValueError) as error:
            raise ScanFailure(f"Cannot read batch {filename}: {error}") from None
        print(post_scan(base_url, tenant_id, key, payload))


if __name__ == "__main__":
    dispatch_files(sys.argv[1:])
