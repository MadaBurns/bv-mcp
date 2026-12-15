---
ref: oauth-sign-in-recovery
title: Improve sign-in guidance and OAuth recovery
bump: patch
plugins: []
---

### Fixed

- Signed-out callers of paid tools now receive sign-in guidance before any plan advice. Connectors still receive the HTTP 401 Bearer challenge that starts sign-in. A signed-in account without access still receives HTTP 403.
- A verified expired access token prompts a fresh sign-in even when API key validation is unavailable.
- A temporary failure reading revocation or entitlement state during sign-in leaves a valid authorization code available for retry until its original expiry. Only one exchange can succeed.
