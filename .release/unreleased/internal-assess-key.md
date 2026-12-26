---
ref: internal-assess-key
title: Least-privilege internal key for twelve single-domain checks
bump: minor
plugins: []
---

### Added

- An optional `BV_MCP_ASSESS_KEY` opens twelve single-domain checks on `/internal/tools/call` and nothing else. Unset, weak or reused, it opens nothing. A structured answer to this caller also names the server release. No change to public tools.
