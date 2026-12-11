---
ref: correlate-certificates-tool
title: Compare a domain with up to four others on certificate evidence
bump: minor
plugins: []
---

### Added

- `correlate_certificates` compares a subject `domain` with 1 to 4 `candidate_domains` on three signals read from the owned CT index: a shared certificate serial, a sibling certificate spanning both apexes, and the smallest gap between issue times (`window_seconds`, 0 to 86400, default 60). Paid tiers only, like `list_certificates_issued`.
- Each signal is `observed`, `absent` or `not-assessed`, exactly as the index reports it, with its reason. `not-assessed` never means unrelated. Shared-certificate evidence exists only for certificates logged after 7 December 2026.
- When the index is unbound or does not answer, every signal of every candidate is `not-assessed` with reason `index-unavailable`. The result is not an error and never `absent`.
- More than four candidates, an empty list, a repeated candidate, or the subject listed as a candidate is refused with a plain message before the index is called.
