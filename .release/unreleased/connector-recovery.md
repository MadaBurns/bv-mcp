---
ref: connector-recovery
title: Improve OAuth sign-in and session recovery for remote MCP clients
bump: patch
plugins: []
---

### Fixed

- A request that needs sign-in now receives a Bearer challenge with discovery metadata and scope when OAuth is available. Only rejected credentials receive `invalid_token`. Bearer scheme matching is case-insensitive. A protected batch prompts for sign-in before sibling calls run.
- Authenticated discovery honors a supplied session ID. Expired sessions return HTTP 404 so clients can initialize again. Headerless authenticated discovery remains available.
- Token exchange rejects an outdated entitlement before issuing an unusable token. Streaming errors retain the request ID. Request reporting separates tool errors, policy denials and throttling.
