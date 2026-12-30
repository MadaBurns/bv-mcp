# SPDX-License-Identifier: BUSL-1.1
import json
import os
import subprocess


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
    expected = len(set(payload["domains"]))
    if not expected:
        # An empty domain list would trigger a scan of the entire watched portfolio.
        raise ScanFailure("No domains to scan")
    cmd = [
        "curl", "--silent", "--show-error", "--fail-with-body",
        f"{base_url}/internal/tenants/scan",
        "-H", f"X-Tenant: {tenant_id}",
        "-H", f"Authorization: Bearer {key}",
        "-H", "Content-Type: application/json",
        "--data-binary", "@-",
    ]
    try:
        response = subprocess.check_output(cmd, input=json.dumps(payload), text=True)
    except subprocess.CalledProcessError as error:
        # The command contains the bearer token. Never print its traceback.
        raise ScanFailure(f"Tenant scan failed (curl exit {error.returncode})") from None

    try:
        result = json.loads(response)
    except ValueError:
        raise ScanFailure("Invalid tenant scan response") from None
    if not isinstance(result, dict):
        raise ScanFailure("Invalid tenant scan response")
    sync = payload["mode"] == "sync"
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
