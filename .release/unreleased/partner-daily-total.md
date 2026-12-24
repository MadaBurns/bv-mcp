---
ref: partner-daily-total
title: Partner keys get a daily total across all tools
bump: minor
plugins: []
---

### Changed

- Partner keys now have a daily total of 100,000 calls across all tools, on top of their per-tool limits, which are unchanged. The first call past it gets HTTP 429 (`-32029`, "… requests per day across all tools"), and allowed calls carry `x-quota-total-remaining`. An owner key that runs as partner, because its address is outside the owner allowlist or can't be seen, gets the same total. Service-binding calls to `/internal/*` are not counted. Free and owner keys are unchanged.
