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

- `/enumerate` pages with `&cursor=<cursor from the previous page>`. A wildcard row (the index folds `*.x` into `x`
  with `wildcard: true`) is listed as both `x` and `*.x`. `certificateCount` is the number of distinct names read.
- A public suffix such as `govt.nz` is a plain range scan on `/enumerate`. On `/sans` it has no registrable apex, so
  the answer is a healthy empty list.
- `/cert-meta` returns `issuer: null` (HTTP 200) when the exact name was never seen; bv-mcp reads that as no answer.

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
| `coIssuance`        | the smallest gap between the two sides' `firstSeen`     | issuance in the same window ("the same ACME minute") |

`firstSeen` IS the certificate's `notBefore` (`src/tailer/observations.ts`), so the issuance signal works whatever
`CERT_DETAILS` is set to. The serial signal does not: with the flag off, no stored row carries a serial, and the
signal reports `not-assessed`, never `absent`.

**Every signal is a status, never a boolean**: `observed`, `absent`, or `not-assessed` with a `reason`
(`no-certificate-details`, `page-limit-reached`, `no-rows`, `subject-has-no-apex`). A question the evidence could
not settle must not read as a measured negative — an investigation that takes `absent` for "we looked and there is
nothing" draws a conclusion the data does not carry. A page limit reached on either side turns a *miss* into
`not-assessed`; a *hit* stays measured, because unread rows could only add matches or closer issuance times.

`sharedIssuers` carries no status: most of the web is one of three CAs, so it is context, not a signal.

## Status codes

| Status  | When                                                                                                        |
| ------- | ----------------------------------------------------------------------------------------------------------- |
| 200     | The index was read. Zero names is a valid answer, with `coverage` present.                                  |
| 400     | Missing or invalid `domain` (a hostname, no wildcard), a cursor the reader rejects, or a bad `/correlate` `against` or `window`. Body: `{ "error" }`. |
| 401     | Missing or wrong bearer key, or `CT_INDEX_ADMIN_KEY` unset (fails closed). The compare is constant time.    |
| 404/405 | Unknown path / non-GET method (after auth).                                                                 |
| 503     | Any reader throw (D1 or R2 fault), the 1500 ms internal budget, or an index that has never been populated.  |

A fault is never an empty 200: bv-mcp treats any non-null answer as final, so an empty 200 on a fault would stop it
falling through to crt.sh. `503` bodies are `{ "error": "ct_index_unavailable" | "ct_index_timeout" | "index_not_ready" }`
and carry no internal detail.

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

**`CERT_DETAILS` is off.** The var appears in neither `wrangler.jsonc` nor `cloudflare.config.ts`, so the
deployed tailer writes name rows without `notBefore`, `serial`, `keyType`, `keyBits`, `sigAlg` or `sanCount`.
`/cert-meta` returns those as null today, and `/correlate`'s `sharedCertificate` reports `not-assessed`. Turning
it on is a config change plus a deploy, and it only enriches rows written after that — rows already stored keep
no serial, so the strongest correlation signal starts from the moment the flag goes on.
