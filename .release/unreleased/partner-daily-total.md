---
ref: partner-daily-total
title: Partner keys get a daily total across all tools
bump: minor
plugins: []
---

### Changed

- Partner keys now have a daily total of 100,000 calls across all tools, on top of their per-tool limits, which are unchanged. The first call past it gets HTTP 429 (`-32029`, "… requests per day across all tools"), and allowed calls carry `x-quota-total-remaining`. An owner key used from an address outside the owner allowlist runs as partner, so it gets the same total. Service-binding calls to `/internal/*` are not counted. Free and owner keys are unchanged.
