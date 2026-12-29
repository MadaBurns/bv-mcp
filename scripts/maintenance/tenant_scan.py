# SPDX-License-Identifier: BUSL-1.1
import json
import os
import subprocess


def require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise SystemExit(f"Missing required environment variable: {name}")
    return value


def post_scan(base_url: str, tenant_id: str, key: str, payload: dict) -> str:
    cmd = [
        "curl", "--silent", "--show-error", "--fail-with-body",
        f"{base_url}/internal/tenants/scan",
        "-H", f"X-Tenant: {tenant_id}",
        "-H", f"Authorization: Bearer {key}",
        "-H", "Content-Type: application/json",
        "--data-binary", "@-",
    ]
    try:
        return subprocess.check_output(cmd, input=json.dumps(payload), text=True)
    except subprocess.CalledProcessError as error:
        # The command contains the bearer token. Never print its traceback.
        raise SystemExit(f"Tenant scan failed (curl exit {error.returncode})") from None
