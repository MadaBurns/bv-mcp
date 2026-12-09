---
ref: count-cohort-fields
title: count_cohort_fields counts DMARC policy, mail provider and DNSSEC state across batch jobs
bump: minor
plugins: []
---

### Added

- `count_cohort_fields` counts DMARC policy, inbound mail provider and DNSSEC state across the domains of finished `batch_scan_start` jobs (1 to 50 `job_ids`). It reads stored results and scans nothing. A domain repeated across jobs counts once; domains that do not exist, have a broken delegation or were not scanned are counted apart and left out of every share; each share states its denominator, and a share with no measured domain is `null`, never 0% or 100%. Paid tiers only, and each job must belong to the caller. The public tool count moves from 82 to 83.

### Changed

- Stored `batch_scan_start` results keep each domain's `dmarcPolicy`, `mailProvider`, `dnssecState` and `resolves`. A result stored before this change has none of them: `count_cohort_fields` counts it as not assessed with the reason `not_recorded`.
