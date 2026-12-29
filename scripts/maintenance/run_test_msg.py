# SPDX-License-Identifier: BUSL-1.1
import os

from tenant_scan import post_scan, require_env

BASE_URL = require_env("BV_TENANT_SCAN_BASE_URL").rstrip("/")
TENANT_ID = require_env("BV_TENANT_ID")
INTERNAL_KEY = require_env("BV_WEB_INTERNAL_KEY")
DOMAIN = os.getenv("BV_TEST_DOMAIN", "example.test")

payload = {"mode": "queue", "domains": [DOMAIN], "concurrency": 1}
print(post_scan(BASE_URL, TENANT_ID, INTERNAL_KEY, payload))
