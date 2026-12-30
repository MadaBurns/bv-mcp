# SPDX-License-Identifier: BUSL-1.1
import json
import os
import sys
import time

from tenant_scan import ScanFailure, positive_limit, post_scan, require_env, unique_domains

BASE_URL = require_env("BV_TENANT_SCAN_BASE_URL").rstrip("/")
TENANT_ID = require_env("BV_TENANT_ID")
INTERNAL_KEY = require_env("BV_WEB_INTERNAL_KEY")
DOMAINS_JSON = os.getenv("BV_DOMAINS_JSON", "test/data/domains.json")

limit = positive_limit("BV_SYNC_LIMIT", 10000)
with open(DOMAINS_JSON, "r", encoding="utf-8") as f:
    content = json.load(f)

domains: list[str] = []
for entry in content:
    for row in entry.get("results", []):
        if "domain" in row:
            domains.append(row["domain"])

domains = unique_domains(domains)[:limit]

if not domains:
    raise SystemExit("No domains to scan")

CHUNK_SIZE = positive_limit("BV_SYNC_CHUNK_SIZE", 50)
if CHUNK_SIZE > 50:
    raise SystemExit("BV_SYNC_CHUNK_SIZE must be between 1 and 50")
total_chunks = (len(domains) + CHUNK_SIZE - 1) // CHUNK_SIZE

print(f"Starting {total_chunks} sync batches for {len(domains)} domains...")

success_count = 0

for i in range(total_chunks):
    chunk = domains[i * CHUNK_SIZE:(i + 1) * CHUNK_SIZE]
    payload = {"mode": "sync", "domains": chunk, "concurrency": 10}

    print(f"[{i + 1}/{total_chunks}] Dispatching {len(chunk)} domains...", flush=True)
    start_time = time.monotonic()
    try:
        post_scan(BASE_URL, TENANT_ID, INTERNAL_KEY, payload)
        success_count += len(chunk)
        print(f"Done in {time.monotonic() - start_time:.1f}s")
    except ScanFailure as error:
        success_count += error.completed
        print(f"ERROR: {error}", file=sys.stderr)

print(f"\nCompleted {success_count} domains via sync.")
if success_count != len(domains):
    raise SystemExit(1)
