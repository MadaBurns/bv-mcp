---
ref: BLACK-16
title: List the npm stdio package on the MCP Registry
bump: minor
plugins: []
---

### Added

- The MCP Registry entry lists the `blackveil-dns` npm package (local stdio) beside the hosted endpoint, so registry clients can offer both.
- `npx blackveil-dns` starts the stdio server (a `blackveil-dns` bin alias for `blackveil-dns-mcp`).
