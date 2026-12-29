# SPDX-License-Identifier: BUSL-1.1
import json
import os
import subprocess

from tenant_scan import post_scan, require_env

BASE_URL = require_env("BV_TENANT_SCAN_BASE_URL").rstrip("/")
TENANT_ID = require_env("BV_TENANT_ID")
INTERNAL_KEY = require_env("BV_WEB_INTERNAL_KEY")
TENANT_DB_NAME = require_env("BV_TENANT_DB_NAME")
LIMIT = int(os.getenv("BV_RESCAN_LIMIT", "500"))

cmd = [
    "npx",
    "wrangler",
    "d1",
    "execute",
    TENANT_DB_NAME,
    "--remote",
    "--command",
    f"SELECT domain FROM domains LIMIT {LIMIT};",
    "--json",
]
result = subprocess.check_output(cmd, text=True)
data = json.loads(result)

domains: list[str] = []
for entry in data:
    for row in entry.get("results", []):
        if "domain" in row:
            domains.append(row["domain"])

payload = {"mode": "queue", "domains": domains, "concurrency": 25}
print(post_scan(BASE_URL, TENANT_ID, INTERNAL_KEY, payload))
