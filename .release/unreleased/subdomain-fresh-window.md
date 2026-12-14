---
ref: subdomain-fresh-window
title: Keep subdomain lookups fresh for six hours
bump: patch
plugins: []
---

### Changed

- A repeat `discover_subdomains` lookup for the same domain is now answered from the cached result for six hours instead of one. Setting `force_refresh` still runs a live lookup, and the seven-day fallback used when every certificate source fails is unchanged.
