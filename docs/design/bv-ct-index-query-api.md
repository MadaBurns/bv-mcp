# bv-ct-index query API

The `bv-ct-index` sidecar answers the three routes bv-mcp already calls on its `BV_CERTSTREAM` binding, plus
`/correlate`, which has no bv-mcp caller yet and is new surface (see "Correlation" below).
Code: `packages/bv-ct-index/src/api/` (handler, auth, correlate) and `fetch` in `packages/bv-ct-index/src/index.ts`.
Every response is read from the run index through `IndexReader` (`src/indexer/read.ts`).

## Routes

All routes are `GET`, take `?domain=<hostname>`, and need `Authorization: Bearer <CT_INDEX_ADMIN_KEY>`.
`/health` is the only open route.

| Route                 | Reader call                                | Fields bv-mcp reads                                              |
| --------------------- | ------------------------------------------ | ---------------------------------------------------------------- |
| `/enumerate?domain=d` | `scan(d, {limit: 500})`                    | `subdomains[]`, `certificateCount`, `timedOut`, `cached`         |
| `/sans?domain=d`      | `siblings(apexOf(d), {limit: 500})`        | `names[]`, `certificateCount`, `timedOut`, `truncated`, `cached` |
| `/cert-meta?domain=d` | `scan(d, {limit: 1})`, exact-name row only | a non-empty string `issuer`                                      |
| `/correlate?domain=d&against=e[,f,g,h]` | `scan` per domain + `siblings(apexOf(d))`, all at `{limit: 200}` | no bv-mcp caller yet; shape set here |

Additive fields (bv-mcp reads `coverage`, `truncated` and `entries[]` since SQ-345): `truncated` and `cursor` and `entries[]` on `/enumerate`, `apex` on `/sans`,
`firstSeen`, `notAfter` and `wildcard` on `/cert-meta`, and on all three a `coverage` object:

```json
{ "source": "bv-ct-index", "indexStartedAt": "...", "freshThrough": "...", "historyWindow": "forward-from", "truncated": false }
```

- `/enumerate?domain=d&since=&until=` keeps only names issued in the window and answers `window: { since, until, status, note, reissueCaveat }`.
  `since` is inclusive, `until` exclusive; both take an ISO date or timestamp, and a bare `until` date runs to the end of
  that UTC day. A name matches when its earliest `notBefore` (`firstSeen`) or the `notBefore` of its newest certificate
  (`details`, `matchedOn: ["latestCertificate"]`) falls inside. A name also matches when its recorded `lastIssued` falls
  inside and differs from both of those dates (`matchedOn` gains `"lastIssued"`). A row with no recorded `lastIssued`
  can match the window on its first date or its certificate detail date, but not on any other re-issue, so every
  windowed answer carries `window.reissueCaveat`, a fixed statement that an empty or partial result says nothing about re-issues of names with no recorded latest issue date. One request reads up to 8 raw pages and answers with a
  `cursor` and `truncated: true` when more remain, so a page can be empty while later pages still match; keep paging
  until `cursor` is null. `window.status` is `covered`, `partly-covered` or `not-covered` against `indexStartedAt` and
  `freshThrough`: the index is forward-only, so an empty window that is not `covered` means not looked at, never none
  issued. A bad `since`/`until` (or `since` not before `until`) answers 400. Searching all domains by window is the
  separate unbuilt key space under "Not done here".
- A windowed request returns at most 500 matching names. The first raw page and metadata must succeed within
  the 1500 ms budget. Subsequent raw pages share the first 900 ms of that budget. If the time share runs out,
  resume with the cursor from the last completed page and the same domain and dates. Even a page with no matches
  can carry a cursor. A storage failure still returns 503. A new request resumes strictly after the cursor key.
- `/enumerate` pages with `&cursor=<cursor from the previous page>`. A wildcard row (the index folds `*.x` into `x`
  with `wildcard: true`) is listed as both `x` and `*.x`. `certificateCount` is the number of distinct names read.
- A public suffix such as `govt.nz` is a plain range scan on `/enumerate`. On `/sans` it has no registrable apex, so
  the answer is a healthy empty list.
- `/cert-meta` returns `issuer: null` (HTTP 200) when the exact name was never seen; bv-mcp reads that as no answer.
- `lastIssued` on each `/enumerate` entry and on `/cert-meta` is the latest `notBefore` of any certificate seen for the
  name, beside `firstSeen`, the earliest, so a re-issue on an incident day shows even when the first certificate is old.
  It is a status: `{ "status": "observed", "at": "<ISO>", "coverage": "since-recording-began" }`, or `{ "status":
  "not-assessed", "at": null, "reason": "last-issued-not-recorded" }` when the row holds none. A row holds none when it was
  written before the `LAST_ISSUED` switch was on or while it was off (runbook 9c), or when the indexer refused the queued
  value. Such rows are never backfilled, and the value is never reported as equal to `firstSeen` or as "not re-issued".
  `coverage` is fixed on every observed value: the date is the latest of the certificates seen while recording was on, so
  when a row also holds certificates from before that, it is a lower bound. Per-row completeness is not inferred.
  `/cert-meta` gives `lastIssued: null` when the name was never seen.

## Correlation

`/correlate` answers the opposite question to the other routes: not "what names does this domain have" but "do
these domains share a certificate operator". It is the attribution query no public CT service answers in one
call, and it reads only rows the index already holds. Code: `packages/bv-ct-index/src/api/correlate.ts`.

One subject domain, one to four candidates (`against`, comma separated), and an optional `window` in whole
seconds (default 60, cap 86400). Three independent signals per candidate:

| Signal              | What it reads                                           | What it proves                                    |
| ------------------- | ------------------------------------------------------- | ------------------------------------------------- |
| `sharedCertificate` | a `details.serial` carried by a name of both domains    | the same certificate covered both. Needs `CERT_DETAILS` |
| `siblingLink`       | the candidate's apex in the subject apex's sibling set  | some certificate spanned both apexes              |
| `coIssuance`        | the smallest gap between the two sides' issuance times, on the `basis` it names | issuance in the same window ("the same ACME minute") |

`firstSeen` IS the certificate's `notBefore` (`src/tailer/observations.ts`), and every CA backdates it differently
(about an hour, a full day, or midnight UTC), so two CAs' `notBefore` values are two clocks with two offsets. In a
measured case four certificates issued within 21 minutes by log time spread to 70 minutes by `notBefore`. `coIssuance`
therefore chooses its clock explicitly and reports it in `basis`:

| `basis`                    | Measured on                                                              | When                                                      |
| -------------------------- | ------------------------------------------------------------------------ | --------------------------------------------------------- |
| `log-entry`                | `loggedAt`, the earliest CT log entry for the name (CA-independent)      | both sides have rows carrying `loggedAt`                  |
| `not-before-same-issuer`   | `notBefore`, only between rows with one identical non-empty issuer       | no `loggedAt` on both sides, and the sides share an issuer |
| `null`                     | nothing                                                                  | otherwise: `not-assessed`, reason `issuance-clocks-not-comparable` |

Two empty issuer strings are not an identical issuer. Rows written before `loggedAt` existed never carry it and are
never backfilled, so for them only the same-issuer basis is available, and a cross-CA pair reports `not-assessed`
rather than a gap that two clocks cannot support. The signal works whatever `CERT_DETAILS` is set to; the serial
signal does not: with the flag off, no stored row carries a serial, and it reports `not-assessed`, never `absent`.

`siblingLink` also carries `apexCount` when the sibling row has it: the distinct apexes on the certificate that
linked the pair (minimum across linking certificates). It is context, not a status. A high count means a bulk
certificate bundling unrelated tenants (162 certificates in one sample carried exactly 100 names, Let's Encrypt's
SAN limit), so discount the link. It is omitted, never defaulted, on rows that predate it.

**Every signal is a status, never a boolean**: `observed`, `absent`, or `not-assessed` with a `reason`
(`no-certificate-details`, `page-limit-reached`, `no-rows`, `subject-has-no-apex`, `issuance-clocks-not-comparable`,
`issuance-population-incomplete`). A question the evidence could
not settle must not read as a measured negative — an investigation that takes `absent` for "we looked and there is
nothing" draws a conclusion the data does not carry. A page limit reached on either side turns a *miss* into
`not-assessed`; a *hit* stays measured, because unread rows could only add matches or closer issuance times.

The subject's sibling set has its own 200-row limit. A matching row remains `observed` when that set is cut short.
Unresolved sibling links report `not-assessed` with reason `page-limit-reached`, and both top-level and coverage
truncation flags are true. The name scans keep their own truncation flags.

The same rule covers rows the chosen basis could not examine, for the same reason: on the `log-entry` basis when
only some rows carry `loggedAt`, and on the `not-before-same-issuer` basis when a second issuer is present, the
comparison ran over part of the population, so a *miss* reports `not-assessed` with reason
`issuance-population-incomplete` rather than `absent`. A *hit* still stands on the rows that were compared.

`sharedIssuers` carries no status: most of the web is one of three CAs, so it is context, not a signal.

## Status codes

| Status  | When                                                                                                        |
| ------- | ----------------------------------------------------------------------------------------------------------- |
| 200     | The index was read. Zero names is a valid answer, with `coverage` present.                                  |
| 400     | Missing or invalid `domain` (a hostname, no wildcard), a cursor the reader rejects, or a bad `/correlate` `against` or `window`. Body: `{ "error" }`. |
| 401     | Missing or wrong bearer key, or `CT_INDEX_ADMIN_KEY` unset (fails closed). The compare is constant time.    |
| 404/405 | Unknown path / non-GET method (after auth).                                                                 |
| 503     | Any reader throw (D1 or R2 fault), the 1500 ms internal budget, or an index that has never been populated.  |

A `503` carries only `ct_index_unavailable`, `ct_index_timeout` or `index_not_ready` in its `error` field.
Only validated request errors produce a 400. Storage and decoder errors stay private. A completely rejected or empty
delivery leaves `indexStartedAt` and `freshThrough` unchanged.

When discovery recognizes one of these owned-index failures on `/enumerate`, it skips the sibling-only `/sans`
route and uses the remaining budget for its usual direct sources. Unrecognized legacy responses keep their existing
fallback. Issuance-window queries and certificate correlation require the owned index and report unavailable on failure.

## Not done here

Done since SQ-345: bv-mcp reads `truncated` and `coverage` and has a `forward-from` history window
(`src/lib/ct-coverage.ts`). A truncated, young (under 200 days) or stale (over 6 h) answer is partial, not final.

**Discovery by issuance window is NOT done.** `/correlate` confirms a link between domains a caller already
names; it cannot find unknown candidates. "Which domains had a certificate issued between t0 and t1" needs a
second key space, because every run is sorted by reversed name and the catalog prunes by that key alone, so a
time query has no range to scan. Sketched design: one row per (minute, apex) under a `t\x00` prefix, written by
the tailer beside the name rows. Volume is roughly one row per certificate rather than one per name, so it is far
cheaper than indexing name rows by time, but it still changes stored bytes and touches the tailer, the codec, the
compactor and the read path's run-kind test. It needs an operator decision on storage, not just a PR.

**Co-issuance on a log-entry basis covers new rows only.** `loggedAt` is captured by the tailer from the change
that added it; earlier rows are not backfilled. Until a domain's rows are rewritten with it, cross-CA co-issuance
for that domain reads `not-assessed`. When a side has some rows with `loggedAt` and some without, the measurement
uses only the rows that carry it and a miss reports `issuance-population-incomplete`, so the gap is never passed
off as covering the older rows.

**The cross-CA refusal is deliberately conservative, and could be tightened.** A cross-CA `notBefore` pair is
refused however far apart it is, yet CA backdating is bounded in practice (hours, at most about a day): a pair
days apart is outside any plausible window whichever clock it is read on. A sounder rule would compare the gap
against `window + MAX_BACKDATING_SKEW` and refuse only inside that band, which would restore a measured `absent`
for obviously-unrelated domains. Not done here: it needs a defended value for the skew bound, measured across
CAs rather than assumed, and that measurement is the unlock — not a code change.

**`CERT_DETAILS` is on** (`wrangler.jsonc` and `packages/bv-ct-index/cloudflare.config.ts` both carry `"on"`;
parity is held by `test/audits/infra-probe-wrangler.audit.test.ts`), so the tailer writes `notBefore`, `serial`,
`keyType`, `keyBits`, `sigAlg` and `sanCount` on rows it indexes from then on. It enriches only rows written
after the flag went on: rows stored before it carry no serial, and for them `sharedCertificate` still reports
`not-assessed`. There is no backfill, so the serial signal's coverage grows forward only.
