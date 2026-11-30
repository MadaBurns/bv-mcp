---
ref: remove-check-dbl
title: Remove the check_dbl tool
bump: minor
plugins: []
---

### Removed

- `check_dbl` is removed. Its three sources cannot be used: Spamhaus DBL refuses this vantage and its free terms are for non-commercial use, SURBL's usage policy requires an agreement for any product or service that uses its data, and URIBL alone refused the querier with 127.0.0.1. In production the tool returned a score of 85 for clean domains with only one of the three zones answering. A call to `check_dbl` now fails as an unknown tool, and `tools/list` no longer includes it. `check_rbl` and `check_mx_reputation` are unchanged. `scan_domain` never ran `check_dbl`, so no scan score, grade or finding moves and `SCORING_MODEL_VERSION` is unchanged.
