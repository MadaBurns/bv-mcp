---
ref: rejected-protocol-version-label
title: Record which kind of protocol version a rejected request asked for
bump: patch
plugins: []
---

### Changed

- When a request is refused because its `MCP-Protocol-Version` header names a version this server does not support, the `mcp_http_error` event now carries one more value at the end: `2026-07-28` for the newer revision, `older_known` for `2024-11-05`, or `other` for anything else. The raw header is never stored, and the same label is added to the log line. The response to the client is unchanged.
