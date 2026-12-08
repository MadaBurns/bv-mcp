---
ref: ct-certificates-issued-window
title: List the certificates issued for a domain in a date window
bump: minor
plugins: []
---

### Added

- `list_certificates_issued` returns the names on certificates issued for one domain between `since` (inclusive) and `until` (exclusive), read from the owned CT index. Results past the first page are reached with `nextCursor`, passed back as `cursor`; a page that is not the whole answer says `truncated: true`. Paid tiers only, like `discover_subdomains`.
- The answer carries `window.status` (`covered`, `partly-covered`, `not-covered`) and a note. The index is forward-only from 2026-10-17 and holds unexpired certificates only, so an empty result outside coverage reads as not looked at, never as none issued. A failed lookup is an error result, not an empty window.
- The `bv-ct-index` `/enumerate` route accepts `since` and `until` beside `cursor`. A bare `until` date covers that whole UTC day. Each entry then names the clock that matched (`firstSeen`, or `latestCertificate` for a renewed name). Requests without a window answer exactly as before.

### Limits

- The index keeps one row per name, so results are distinct names, not certificates. Searching every domain by window is not offered: it needs a second key space (see `docs/design/bv-ct-index-query-api.md`).
