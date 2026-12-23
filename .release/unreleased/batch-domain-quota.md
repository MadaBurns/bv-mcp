---
ref: batch-domain-quota
title: Multi-domain scans count once per domain on the daily limits
bump: minor
plugins: []
---

### Changed

- `batch_scan`, `batch_scan_start`, `compare_domains` and `prioritize_portfolio_leads` count as one request per listed domain on an authenticated key's per-tool daily limit and daily total. They counted as one call before, whatever the length of the list. A `brand` call to `prioritize_portfolio_leads` counts as 10, the most domains it scans. The limits themselves are unchanged. See [How multi-domain scans count](docs/client-setup.md#how-multi-domain-scans-count).
- A call that needs more requests than are left gets HTTP 429 (`-32029`). It scans nothing, uses nothing up, and the message and `x-quota-remaining` say how many are left.
- Partner keys count per domain on the per-tool limit and still have no daily total. Owner keys stay unlimited. Free and agent keys cannot call these tools. Service-binding calls to `/internal/*` are not counted.
