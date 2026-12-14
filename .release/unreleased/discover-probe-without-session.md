---
ref: discover-probe-without-session
title: Answer a server/discover probe on a supported revision without a session
bump: patch
plugins: []
---

### Fixed

- A `server/discover` request that carries a supported `MCP-Protocol-Version` header, or none, no longer needs a session. It receives the standard JSON-RPC "Method not found" error with HTTP 200 instead of a missing-session HTTP 400, creates no session, and is no longer counted as an HTTP failure in request reporting.
- A `server/discover` probe no longer counts toward fuzzing detection. Its "Method not found" answer is a routine step for newer clients, so it writes no unknown-method counter and cannot add to a caller's fuzzing alert.
- A `server/discover` request that does carry an `Mcp-Session-Id` is still validated: an expired or unknown session ID gets the usual HTTP 404, so the client re-initializes.
- A `server/discover` probe at a newer protocol revision this server does not support still receives HTTP 400 with an Invalid Request error and no `supported` list. Under the 2026-07-28 revision, that is what tells a client to fall back to `initialize`. Request reporting still records it as an unsupported protocol version.
