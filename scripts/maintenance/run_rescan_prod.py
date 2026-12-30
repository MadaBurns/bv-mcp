# SPDX-License-Identifier: BUSL-1.1
import json
import subprocess
from pathlib import Path

from tenant_scan import MAX_PORTFOLIO_DOMAINS, positive_limit, post_scan, require_env

BASE_URL = require_env("BV_TENANT_SCAN_BASE_URL").rstrip("/")
TENANT_ID = require_env("BV_TENANT_ID")
INTERNAL_KEY = require_env("BV_WEB_INTERNAL_KEY")
TENANT_DB_NAME = require_env("BV_TENANT_DB_NAME")
LIMIT = positive_limit("BV_RESCAN_LIMIT", 500)
if LIMIT > MAX_PORTFOLIO_DOMAINS:
    raise SystemExit(f"BV_RESCAN_LIMIT must not exceed {MAX_PORTFOLIO_DOMAINS}")

# Resolve from this checkout even when launched outside it. No shell or npx.cmd.
ROOT = Path(__file__).resolve().parents[2]
wrangler = subprocess.check_output(
    ["node", "-p", "require.resolve('wrangler')"], cwd=ROOT, text=True
).strip()

cmd = [
    "node",
    wrangler,
    "d1",
    "execute",
    TENANT_DB_NAME,
    "--remote",
    "--command",
    f"SELECT domain FROM domains LIMIT {LIMIT};",
    "--json",
]
result = subprocess.check_output(cmd, cwd=ROOT, text=True)
data = json.loads(result)

domains: list[str] = []
for entry in data:
    for row in entry.get("results", []):
        if "domain" in row:
            domains.append(row["domain"])

payload = {"mode": "queue", "domains": domains, "concurrency": 25}
print(post_scan(BASE_URL, TENANT_ID, INTERNAL_KEY, payload))
