---
ref: kept-sign-in
title: Owner-approved sign-ins that renew, off by default
bump: minor
plugins: []
---

### Added

- Kept sign-ins, off by default (`ENABLE_KEPT_SIGN_IN`). A workspace owner can let Claude renew its one-hour access for up to 30 days, so scheduled scans keep running. `/oauth/token` then accepts `grant_type=refresh_token` and gives a new code each time. bv-web checks the person, their role and the plan before every renewal. Access tokens still last one hour. While it is off nothing changes: no renewal code is issued and the discovery metadata is the same.
