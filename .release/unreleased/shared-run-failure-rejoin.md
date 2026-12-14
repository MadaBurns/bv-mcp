---
ref: shared-run-failure-rejoin
title: A caller that joined a failed shared lookup runs it again once
bump: patch
plugins: []
---

### Fixed

- When identical tool calls arrive together, later callers join the lookup that is already running. If that shared lookup failed, every caller that had joined it reported the failure as its own internal error without measuring anything. Now the first of those callers runs the lookup again and the others join that run. A failure of the second run is still reported, so a genuine fault is not hidden.
