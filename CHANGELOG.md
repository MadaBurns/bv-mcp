# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/), and this project adheres to [Semantic Versioning](https://semver.org/).

_Entries for released versions below were edited on 2026-09-09 to remove a third-party vendor name. Tool, view, file and type identifiers in those entries are shown under their current (post-rename) names; at the versions listed they shipped under earlier names. A further edit on 2026-09-23 redacted client domain names cited as fact-check examples in historical entries, shown as `<redacted>` or a neutral brand description; no scoring, detection, or behavioral semantics changed._

## [Unreleased]

Some `check_lookalikes` ratings and scores change, upward only (scoring model 2.19.0). `scan_domain` scores do not change. The bundled package stays at dns-checks 2.23.0.

### Changed

- `check_lookalikes` no longer rates a lookalike high only because its zone answers for any subdomain. Ordinary web hosting does this too. A parking network's mail server or nameserver still gives high.
- `check_lookalikes` rates a lookalike with mail low instead of medium when it was registered over two years ago and its likeness could be chance: the same word under another ending, or one letter off. The field is `ratingLoweredBy`. These are not lowered: a name that adds a word or swaps a letter for a digit, a name whose age or own records could not be read, and a name transferred under 90 days ago.
- `check_lookalikes` says when a lookalike's mail servers are only its registrar's published defaults. It covers Porkbun, and the field is `registrarDefaultMail`. The lookalike is still listed as having mail records.

### Fixed

- The `check_lookalikes` summary no longer suggests that DMARC on your domain stops mail from a lookalike domain. It reads the policy that applies to your domain and does not advise one that is already in place. It says that your domain has no policy only when every level above it was read and is empty too, including a registry such as `.gov`. Otherwise it says that the policy was not established.

## [3.143.1] - 2027-01-01

### Fixed

- The weekly rescan retries a failed tenant lookup up to twice. If the lookup still fails, it logs the failure, tries to send one combined operator alert, and continues with the other tenants.

## [3.143.0] - 2027-01-01

Some website (`ssl`) scores change, in both directions (scoring model 2.18.0, dns-checks 2.23.0). The main change is downward: a site that sends HTTPS visitors back to plain HTTP at a later step scored 100 when its first answer carried HSTS, and now scores 60 in that check. The other changes concern rare answers. The dns-checks changelog lists each case.

Three things can need a change on your side. `analyze_drift` refuses some baselines that it accepted before. `blackveil drift compare` can return another exit code when the new scan could not read everything. And `compare_baseline` can answer `null` where it passed before. See Changed and Fixed.

### Added

- `analyze_drift` marks an SPF problem in `regressions` with `"evidence": "incomplete_before"` when the earlier scan could not read all of SPF and may have missed it. Both text formats add: "Part of SPF could not be read last time, so this may be older." The mark is a caution, not a finding about the cause: a problem that is new can carry it too. It does not change the verdict or move a problem out of `regressions`. As before, `regressions` covers only categories that both scans measured.
- `analyze_drift` returns `"redirectEndUnseen": true` when the new scan could not see where an HTTPS redirect ends and a website change was left out for that reason. Both text formats add: "This scan could not see where the HTTPS redirect ends, so no website problem is counted as fixed and no change of the total score is given."
- `analyze_drift` names what SPF could not read in the current scan, in its text and in the new field `unreadSpfTargets`.

### Changed

- The grade badge shows `partial` when SPF was only partly read, and its title says so. The grade and colour stay the same.
- `unreadSpfTargets` in `scan_domain` gives each name once and without a dot at the end. A target that is not a DNS name is given as `unknown`.
- `analyze_drift`: when SPF was read only in part in one of the scans, a new problem of medium severity or higher now gives `regressing`, or `mixed` beside a fix. This covers problems in every category that both scans measured. A medium problem gave `inconclusive` before.
- `blackveil drift compare` returns exit code 4, incomplete evidence, whenever the new scan could not read all of SPF. It returned 0 for such a scan when the verdict was `regressing`, `mixed` or `improving`. With complete scans nothing changes: the code is 0 for every verdict except `inconclusive`, also for `regressing`, so read `classification` to act on a regression. The code is also 4 when the report has `redirectEndUnseen`. Command line versions before this one go by the verdict alone, so they return 0 instead of 4 where a medium problem now gives `regressing` or `mixed`.
- `compare_baseline` no longer passes `max_critical_findings`, `max_high_findings`, `require_spf` or `require_dkim` when a part that was not read may hold a problem that breaks the rule. The rule is listed in `inconclusiveRules`, and `passed` is `null` when nothing else fails. This covers SPF, DKIM, DANE, subdomain takeover and the end of an HTTPS redirect. A site whose redirect target always refuses the scanner gives `null` for `max_critical_findings` in every scan. The `score` and `grade` rules still go by the score as given.
- `validate_fix` returns `partial` instead of `fixed` for `ssl`, `dkim` and `dane` when the check could not read everything, as it already did for `spf` and `dmarc`. The hint says: "Some checks could not complete. Retry to verify them."

### Fixed

- A website problem that an earlier scan found, such as "HTTPS redirects to HTTP", is not called fixed or lost when the new scan could not see where the redirect ends, for example because of a loop, a 503 or a timeout. `analyze_drift` then gives no score change (`scoreDelta` is `null`), and the verdict is `inconclusive` unless something else changed. The weekly tenant alert compares with the last scan that saw the end. The same holds for a missing redirect from the plain address when that address gives no usable answer; there the verdict can be `stable`.
- `analyze_drift` gives no score change when points came back only because DKIM, DANE or subdomain takeover was not read in full, or when the score is higher and only one of the scans could score the website check.
- The weekly tenant alert reports a high or critical website problem when none of the earlier scans it looks at could judge it. It looks at the latest earlier scan and at most 26 older ones. Before, it left the problem out. `analyze_drift` has a limit here that earlier versions also have: when the older scan could not score the website check at all, for example because the redirect had no HSTS header and ended in a 503, it does not list a website problem that the new scan finds, and the verdict can be `stable`.
- `analyze_drift` refuses a baseline whose `unreadSpfTargets` is not a list of DNS names, and says so. Earlier versions accepted text that is not a name, and read a value that is not a list as a complete scan. One dot at the end of a name is accepted, because scans saved by 3.142.1 and 3.142.2 can have it. A scan that these versions saved with a target that is not a name, such as `mail.example.com/24`, is refused: take a new scan in that case.
- `analyze_drift` refuses a baseline that has no category in `categoryScores`, or a score there that is not a number, and says so. Earlier versions accepted a baseline without categories and then left out every new problem, even an SPF record with its own `+all`. In a baseline with an `overall` score, a category with `null` is still compared by its findings, but no longer gives a score change from `null`.
- `check_ssl` and `scan_domain` follow a redirect from one HTTPS address to another to its end, also when the first answer carries HSTS. A step to plain HTTP is reported as "HTTPS redirects to HTTP" at any step, on any port and in any spelling. The plain HTTP target of such a step is never contacted, and neither is an HTTPS target on a port other than 443. When the end could not be seen, the result says so and no longer says "HTTPS and HSTS properly configured".
- `check_ssl` says "HTTP to HTTPS redirect not assessed" when the plain HTTP address does not answer, or answers 202, 204, 205, 401, 403, 429 or 5xx. Before, the result said nothing about the redirect. The score does not change. The verdict line says that HTTPS was measured.
- A 304 or a 405 is not read as a page. On the plain address it no longer costs points. On the HTTPS address, a 304 leaves the check out of the score, and so does a redirect that ends in 304 or 405 when the first answer carried no HSTS.
- A 300, 305 or 306 is not read as a redirect, because browsers do not follow it. On the plain address with an HTTPS target it now counts as a missing redirect (85 instead of 100). On the HTTPS address the score can go up or down.
- A plain address that redirects to `HTTPS://` in capitals no longer counts as a missing redirect.
- The text of "HTTPS redirects to HTTP" no longer says that traffic is exposed to interception. It names the risk for software that follows the address as written.

## [3.142.2] - 2026-12-31

### Fixed

- The weekly tenant alert can now report a high or critical SPF problem, such as a record that lets any server send, when no earlier scan of the domain could read all of SPF. Before, it left the problem out and then treated it as unchanged. The problem is sent as `gained`, which here means found now: it can be older than this week. The change does not go back to weeks already passed.

## [3.142.1] - 2026-12-30

Some SPF and subdomain takeover scores change, in both directions (scoring model 2.17.0, dns-checks 2.22.0). On made-up domains, one cause moved the overall score by at most 6 points down or 8 points up. The dns-checks changelog lists each case.

### Added

- `scan_domain` lists the SPF names it could not read in `unreadSpfTargets`. The field is present only when there are any.
- `explain_finding` explains an SPF record that lets any server send through an address range.

### Changed

- Maintenance scan scripts now use the dedicated tenant credential and send the selected tenant scope. Batch dispatch requires explicit targets. Unknown scan options and conflicting selectors return HTTP 400. Omit both selectors to request the watched portfolio through the API.
- Release verification checks the exact public tool inventory from the release checkout and validates every session version, including retries.
- A scan is no longer cached while its SPF check could not read an include, a redirect or a host. A domain whose include never answers is scanned afresh each time.

### Fixed

- Partial SPF results no longer imply a resolved finding or a comparable score change. Tenant scans retain the missing measurement, and the CLI returns exit code 4 for incomplete scans and batches.
- Vault readiness follows observation time. Change verification checks the order of the original failure, request and verified readback. Shared evidence must remain available through the requested date.
- Portfolio and discovery imports report database failures. A portfolio request returns HTTP 503 if every write fails. Maintenance batches reject incomplete responses and handle alternate DNS separators consistently.
- An SPF record whose addresses cover every server, such as `ip4:0.0.0.0/0`, `ip6:::/0` or `a/0`, is now reported as open to any sender, like one that ends in `+all`. This applies to `check_spf`, `assess_spoofability`, `simulate_attack_paths` and the maturity stage. A record that was open in several pieces scores higher than before, because one critical finding replaces several high ones. `resolve_spf_chain` reports such a range behind an include or redirect. It looks up no addresses, so it does not judge `a/0` or `mx/0`.
- An SPF include or redirect that could not be read no longer looks like a clean pass. `check_spf` says "Not assessed" and names what was not read, also beside other findings. `scan_domain` keeps the SPF score, names what was not read, and does not say "No security issues found".
- A stopped Azure site is reported as stopped, not as a possible takeover.
- A host name that contains "altname" is no longer read as a certificate fault.
- A dead API Management or Container Apps name is no longer called safe because it has a TXT record. For App Service, only a real verification ID counts.

## [3.141.4] - 2026-12-30

The scoring model stays at 2.16.0. The bundled package is dns-checks 2.21.2.

### Fixed

- Tenant scans reject explicit empty selectors. Omit both selectors to scan watched domains. Duplicate domains count once for quota and scan mode selection.
- Scan audits record dispatch and scan failures. If the queue accepts no targets from a nonempty batch, the API returns HTTP 503. Reports remain available for cycles with no saved results.
- Maintenance scripts deduplicate domain variants before batching and reject oversized rescan requests before dispatch.
- Monthly reviews require corrective tasks to match the subject and cleared state of their evidence. Supplier and insurance controls with the same identifier stay separate.

### Changed

- Deployment and Registry publication are separate steps. The protected Registry workflow checks the GitHub release, npm package and production version before publication.
- The WASM helper uses one permission policy. CI runs its Rust tests before building the module.

## [3.141.3] - 2026-12-30

The scoring model stays at 2.16.0. The bundled package is dns-checks 2.21.2.

### Fixed

- Weekly rescans select the comparison baseline when creating the cycle. A temporary registry failure can no longer erase that baseline. Alerts remain eligible for retry when an active tenant's database binding is unavailable.
- Maintenance scripts reject zero and negative scan limits and empty batches. Production rescans use the installed Wrangler CLI through Node so they also run on Windows.
- Monthly reviews stay incomplete until outstanding corrective actions have verified evidence. Future-dated scans and reviews cannot establish readiness early.
- Live renewal reminders accept the requested vendor JSON media type and standard JSON, including charset parameters.
- Deployment checks detect changes to service entrypoints. Release verification requires a matching version from every probe, including when another probe returns an empty result.

### Changed

- Operators must set `BV_TEST_DOMAIN` to an enrolled domain before running either maintenance smoke script.

## [3.141.2] - 2026-12-29

The scoring model stays at 2.16.0. The bundled package is dns-checks 2.21.2.

### Fixed

- Scan maintenance commands report partial results and exit with an error when the server queues or completes fewer domains than requested. Batch requests stream directly to curl and keep credentials out of failure messages.
- The scanner queue retries tenant lookup outages and reports exhausted attempts. An inactive or missing tenant is acknowledged after the retry budget.
- Alert delivery and reconciliation rotate through pages of up to 100 cycles every 15 minutes so repeatedly failing cycles cannot block the rest.
- Vault controls and corrective actions use observation time to resolve simultaneous submissions. Unresolved findings take precedence on exact ties, and stale corrective evidence blocks readiness through the review date.
- Both deployment drift checks run the installed Wrangler CLI directly through Node on Windows and other platforms.

### Changed

- CI and local preflight run the maintenance scan regression tests.

## [3.141.1] - 2026-12-29

The scoring model stays at 2.16.0. The bundled package is dns-checks 2.21.2.

### Fixed

- Weekly rescans rotate through active tenants in batches of up to 100. Registries with more than 100 active tenants now reach later tenants on subsequent weeks.
- When active impersonation is detected, weak DMARC findings keep their critical label even if their display wording changes. Older cached results still work.
- Tenant scan maintenance scripts report HTTP failures and send payloads without leaving temporary files on disk.
- The registrar label audit checks values inside nested arrays.

### Changed

- Brand discovery and classification share the same rules for generated signals. The CLI and Worker share SHA-256 formatting without changing existing identifiers.

## [3.141.0] - 2026-12-29

The scoring model stays at 2.16.0. The bundled package is dns-checks 2.21.1.

### Added

- **Business reviews in the CLI.** `evidence brief` and `evidence review` turn saved scans into printable briefs and monthly reviews. `suppliers onboard` and `renewals` prepare supplier registers, reminders and calendar files.
- **Signed evidence checks in the CLI.** `vault`, `operations` and `incidents` verify signed exports offline against a trusted public key that you supply. `response-policy` creates, checks and simulates incident policies without sending anything.
- Full scan reports open with a business brief: up to three findings, one per control, each with a suggested owner and next step.
- Certificate answers from the owned index report how far behind its active logs are.

### Changed

- **CertSpotter is asked before crt.sh** for subdomains and related domains. crt.sh is still asked when CertSpotter fails, is cut short or finds no related domains.
- An owned index that is far behind its logs is treated as partial, so the public sources are asked as well.
- Subdomain counts separate names inferred from wildcard certificates from concrete names.
- Subdomain lookups that were cut short are no longer cached.
- The certificate index reads its logs through separate queues, so one slow log does not delay the others. The queues `bv-ct-index-tail-b` and `bv-ct-index-tail-c` must exist before it is deployed.

### Fixed

- CertSpotter pages are read until an empty page, and a rate limit is remembered so the source is not asked again too soon.
- A related-domain list that reached the certificate cap is no longer treated as complete after crt.sh also answers.
- A scan with incomplete coverage and no findings says so, instead of "No security issues found."
- dns-checks 2.21.1: direct calls to `probeAllIncludes` check at most 15 domains, matching the existing SPF limit.

## [3.140.0] - 2026-12-26

Some HTTP security scores can change (scoring model 2.15.0, dns-checks 2.19.0). A site that redirects and then refuses the scanner is no longer scored on its refusal page.

Some SPF scores can fall (scoring model 2.16.0, dns-checks 2.20.0). A domain whose SPF record includes or redirects to a record that lets every server send now gets the critical finding that its own `+all` would get.

### Added

- Workspace owners can opt into renewable sign-ins for up to 30 days. Each renewal checks the user, role and plan and rotates the renewal code. Access tokens still last one hour. Kept sign-in is off by default, so discovery and sign-in stay unchanged unless enabled.

### Fixed

- Tenant scans keep their original measurement time across cycles. Reuse requires a matching DNS observation, the current scoring policy and a graded result without refused lookups from the last 24 hours. Older snapshots can cause an extra scan.
- Scheduled scans keep the previous DNS fingerprint until a successful matching scan is saved. Repeated lookup failures no longer hold up the rest of a large portfolio.
- Portfolio alerts distinguish unread checks from resolved findings. Operators can see scoring policy changes separately in the cycle log.

- **`check_http_security` does not grade a refusal page.** When a site redirects and the page it leads to refuses the request, the result is not assessed. Before, a refusal page with strict headers passed and one without them was reported as missing every header.
- A site that answers only HEAD requests with 403 or 405 after a redirect is now graded on its real page.
- **`check_spf` finds a record that lets anyone send through an include or redirect.** It reports the critical "Permissive SPF: +all" finding and names the record that allows it. Before, an include was not reported and a redirect was a low finding that did not change the score. The low finding for a redirect to `?all` stays. The maturity stage gives such a record no credit, and its next step says to remove the include or redirect. A redirect to a `+all` record that receivers reject as an error is no longer read as open, so that domain's stage can rise.
- `check_spf` names more SPF syntax errors, such as `a:192.0.2.1` and `include:mailhost`. The finding is low and changes no score. `generate` with `artifact: "spf_record"` gives no draft for such a record and names the term to correct, as it already did for other syntax errors.
- **`resolve_spf_chain` reports open records by the same rule as `check_spf`.** An include that lets anyone send is a new critical `open_include` issue. A redirect that does is `open_redirect`, now critical instead of low. A redirect to `?all` stays low. When a chain passes ten lookups, `resolve_spf_chain` can miss an open record that `check_spf` reports. It still raises nothing for a domain's own `+all`.
- `explain_finding` says to remove the include or redirect, or have the target's owner fix it, when that is what lets anyone send.

### Changed

- The bundled dns-checks 2.21.0 parity cases cover indirect SPF findings and malformed targets. The scoring model remains 2.16.0.

- The daily alert on the certificate index's writes fires at a lower level, so a slow rise like December's is reported.

### Removed

- An unused setup field in `smithery.yaml`. The manifest now lists the plain server address.

## [3.139.0] - 2026-12-26

### Added

- An optional `BV_MCP_ASSESS_KEY` opens twelve single-domain checks on `/internal/tools/call` and nothing else. Unset or shorter than 32 bytes, it opens nothing. It must be a new value: if it equals any other secret, the whole Worker answers 503 until that is fixed. A structured answer to this caller also names the server release. No change to public tools, scores or grades.

## [3.138.0] - 2026-12-24

Some DKIM scores can change (scoring model 2.14.0, dns-checks 2.18.0). DKIM scores lower for a domain whose only RSA key is complete, in the usual encoding with exponent 65537, and of 1816 to 2047 or 656 to 1023 bits, when there is no other DKIM finding and every lookup is answered. With several keys, or with a cut-off or oversized key, the score can fall, rise or stay the same.

### Changed

- The certificate index compresses the messages on its entries queue when that makes them smaller (`QUEUE_COMPRESSION`). Turning it off, and how far a rollback may go, are in section 9d of `docs/bv-ct-index-runbook.md`.
- Bulk tenant scans do less work for the same scores and findings. A queued or synchronous tenant scan no longer runs the non-scoring web posture section, which it never saved; `scan_domain` still returns it. The queue consumer recounts cycle progress every 25th saved scan and at the end, not after every domain, so `completed_total` can lag while a cycle runs. `/internal/tenants/scan` queues domains in groups of up to 100 and sends a repeated domain once, so `total` counts distinct domains. The example overlay sets the scanner queue's `max_batch_size` to 1.
- A tenant scan, its findings and the domain's last-scanned stamp are saved in one database trip instead of three or more. The save is all or nothing: when any part fails, nothing is kept and the scan is tried again. Tenant databases reached through a dispatch Worker still save one statement at a time.

### Fixed

- A full scan no longer scores working DNSSEC as broken when one DNS resolver gives an incomplete answer. A scan now asks a second resolver before it reports a broken chain of trust. It scores DNSSEC 0 only when both agree, and leaves DNSSEC out of the score when they do not. An affected domain can score higher, for example D to B, and no longer changes grade between scans because of a missing key answer (scoring model 2.13.0).
- A DNS lookup refused for too many requests (HTTP 429) is asked once more after a short wait, instead of failing at once. Refusals now show in the `doh_primary` analytics row as a fifth number, `http429`. A scan with lookups that stayed refused is not cached. In a queued portfolio scan it is tried again after a minute and nothing is saved, up to the last attempt, which is saved as before. A direct portfolio scan (`POST /scan`) counts it as `errored` and does not save it; scan the domain again under the same cycle id. No score weights change.
- A queued portfolio scan that fails now waits before it is tried again, 30 seconds longer each time. A short database or DNS problem no longer uses up every attempt within seconds and leaves a domain without a score.
- **`check_dkim` reports the exact size of an RSA key.** In the usual encoding, with exponent 65537, a key of 1816 to 2047 bits was reported as 2048 bits with no finding, and a key of 656 to 1023 bits was reported as 1024. The first now gets the "Below recommended RSA key" finding and the second the "Weak RSA key" finding. As the only key, with no other finding, the first scores 85 instead of 100 and the second 60 instead of 85. A single complete key of 1024, 2048, 3072 or 4096 bits scores as before.
- A key with a non-standard header is reported as malformed when it is cut off in DNS before the end of its modulus, and so is a key that declares more than 16384 bits. On its own, a fragment too short to show its size is scored as before.
- When keys are found at more than one selector, short keys with the same finding count once, whatever their sizes. The finding for the smallest key is kept. In tests with one key in the usual encoding at each of two selectors, 1024 and 2047 bits went from 85 to 70, 512 and 1023 bits from 45 to 60, and 1536 and 2047 bits stayed at 85.
- When the lookups for a wildcard DKIM record fail, DKIM can now be scored where it was not assessed, because the key now has a finding. This can happen with a key just under 2048 bits, or with a cut-off or oversized key of 350 characters or more.

## [3.137.0] - 2026-12-24

Partner keys get a daily total across all tools, as agent, developer and enterprise keys already have. No tool, check or score changes.

### Changed

- Partner keys have a daily total of 100,000 calls across all tools, on top of their per-tool limits, which are unchanged. The first call past it gets HTTP 429 (`-32029`, "… requests per day across all tools"), and allowed calls carry `x-quota-total-remaining`. A `scan_domain` run larger than that on one partner key now stops at the total. An owner key that runs as partner, because its address is outside the owner allowlist or can't be seen, gets the same total. Service-binding calls to `/internal/*` are not counted. Free and owner keys are unchanged (#1624).
- Updated `hono` to 4.13.27 and `marked` to 18.4.2 (#1618, #1619). Lint, browser test and CodeQL tooling is updated too (#1613, #1615, #1620, #1621). No response behaviour changes are intended.

## [3.136.0] - 2026-12-23

A DNS lookup that gets no answer is no longer reported as a fault, and one slow nameserver no longer loses a whole check. Two kinds of score change are possible (scoring model 2.12.0, dns-checks 2.17.0). A domain whose lookup failed can score higher, or have a category left out of the score. A domain whose direct nameserver check used to time out can score lower, when the answers it now keeps prove a defect.

### Changed

- The operator alert for the direct name server check fires on a share of its calls, because one slow name server caused one alert. Timeouts and cut-short answers alert from a quarter of the calls and at least three, or when both of two calls fail. If the calls cannot be counted, the first failure alerts as before. Every other service-binding failure still alerts on the first event.

### Fixed

- `check_ns` no longer loses the whole direct check of the delegated nameservers when one of them is slow. The check stops at 4.5 seconds and keeps the answers it has. A defect they prove is reported and scored, so a domain whose direct check used to time out can now score lower. A nameserver that was not heard from is never reported as a defect, and the result says that the check was cut short. Self-hosted deployments that use `BV_INFRA_PROBE` deploy that Worker first. A result cut short always says so, and a direct `check_ns` call does not keep it in the cache.
- **DKIM is "not assessed" when a selector lookup failed and no working key was seen**, instead of "No DKIM records found" or "DKIM keys revoked". When a working key was found, the score is the same and the result names the selectors that could not be looked up.
- **A DNSSEC lookup that gets no answer no longer reads as "DANE without DNSSEC"** for a mail host or a web host. The result says DNSSEC status was not determined.
- **A takeover sweep lists an alias whose target address lookup was not answered as not checked**, instead of dangling. A target that answers NXDOMAIN or an empty answer is still dangling.
- A lookup the resolver does not answer (SERVFAIL, REFUSED) is asked once more in these three places when that reply came within half a second, and is not reused from the scan's lookup cache.
- **`analyze_drift` and the weekly portfolio alert do not call an issue resolved because its lookup failed** in a DKIM or takeover check that read the rest, or because the DNSSEC status of a DANE record was unknown. Drift no longer calls a domain improving or regressing only because a check could not run.
- `check_dane` says when the certificate record of some mail servers could not be looked up.

## [3.135.0] - 2026-12-23

This release fixes existing features. Results now say what could not be measured instead of reading a failed lookup as clean, as a fault or as a change. A monitored domain can send a change alert after this release, because some findings have a new name. One score can move: a subdomain takeover sweep in which no name could be checked is left out of the score, where it counted as 100 before (scoring model 2.11.0, dns-checks 2.16.0).

### Added

- The MCP Registry entry lists the `blackveil-dns` npm package (local stdio) beside the hosted endpoint, so registry clients can offer both.
- `npx blackveil-dns` starts the stdio server (a `blackveil-dns` bin alias for `blackveil-dns-mcp`).

### Fixed

- **A brand audit no longer reports a clean result when discovery could not run.** If the certificate search failed and nothing else surfaced a candidate, the audit read the failure as "no candidates" and passed. It now says discovery could not complete and leaves the category unscored.
- **`validate_fix` no longer says "fixed" and "record match: NO" about the same record.** It compares `expected` only with published records. A DKIM key missing from the common selectors is reported as not assessed. The `resolvedFindings` and `newFindings` fields, which were always empty, are removed.
- **`check_fast_flux` and `check_rbl` no longer read a failed DNS lookup as data.** Fast-flux ignores failed lookups, says how many failed, and raises a high finding only when more than 10 addresses of one record type come and go with a low TTL, so ordinary load balancing and CDN rotation no longer trigger it. The blocklist check names the mail servers it did not check or checked in part, and reports "not assessed" when it checked none.
- **`explain_finding` explains the email finding it is given.** It keeps the severity it was given and no longer describes a missing record as present, or the reverse.
- **`rdap_lookup` says when it could not look.** A lookup no source answered reads as not measured, a subdomain is looked up as its registered domain, a past expiry date raises a warning, and WHOIS answers with dates give age and expiry. An unregistered domain, or a registry answer that carries no data, no longer reads as clean, and an expiry given as a date only counts through the end of that day.
- **`check_shadow_domains` no longer fails your domain for a domain that is not attributed to you.** An alternate-extension domain with mail but no SPF or DMARC is still reported as information; the same gap on a domain attributed to you still fails.
- **`check_lookalikes` and `check_shadow_domains` no longer say Clean when only part of the check finished.** A partial run that found nothing reads "Not assessed", says how many names it checked, and is not cached. A complete clean run still reads Clean.
- **A brand watch no longer reports domains as removed and then added because a lookup failed.** A run that could not measure sends nothing and keeps the last baseline. An audit whose certificate search failed says it is incomplete and gives no score. Each missing domain is judged by its own lookups, so a real removal is still reported when another lookup fails. A lookup that never answers holds a removal back for three runs, not for good.
- **The automatic second pass of a brand audit can no longer lose a good result.** If it fails, stops or comes back worse, the first result stays, its PDF is made and the audit is not counted twice. Worse for any single domain counts as worse.
- **Subdomain takeover sweeps limit how many DNS lookups run at once.** A sweep with names it could not look up is marked partial, lists them in one note, and a direct check no longer reads as Clean. A name that answers SERVFAIL or REFUSED counts as not checked, and a sweep inside a scan uses the scan's shared DNS pool instead of six lookups at a time.
- **Tenant scans: `completed` now equals the domains in the cycle report.** A same-day scan with unchanged DNS is saved for its own cycle, a failed save counts as `errored`, a domain that a parallel call with the same cycle id saved counts as completed, and domains outside the portfolio are listed in the new `not_in_portfolio`. `/report/:cycle_id` answers 404 for an unknown cycle. `/discover` and its audit row give `seeds_failed` and `seeds_incomplete`.
- **The weekly portfolio alert no longer reports findings as lost, then gained, when a check could not run.** Changes in other checks are still sent. A real change made in that week is sent once the check is measured again.
- **`check_dnssec_chain` matches the parent DS record to a published key** by key tag, algorithm and digest, so a stale DS is a broken chain. **`check_nsec_walkability` no longer rates the NSEC3 setup RFC 9276 recommends (0 iterations, no salt) as a fault**, and rates iterations and salt as `check_dnssec` does.
- **Brand audit answers say what was found instead of "Clean, 100/100".** `brand_audit_get_report`, `brand_audit_status` and `discover_brand_domains_findings` take the verdict of the stored result and list the domains by group. A failed audit says failed, a queued one has no score, and stored discovery evidence comes back complete. `list_brand_audit_watches` names each domain, its interval, the outcome of its last run, and a webhook delivery that is still waiting.
- **Brand audit watches show which plan their runs use.** A watch keeps the plan it was registered under; the watch list, the paused message and the documentation now say so and explain how to move it after a plan change.
- **The maturity stage matches what the domain has published.** DMARC p=none with aggregate reports is stage 2 again, an SPF record allowing any sender (`+all`) earns no credit and a neutral one (`?all`) earns none by itself on web-only domains, a validated BIMI logo counts, web-only domains get credit for HSTS, and the next step no longer names controls already in place. Scores and grades are unchanged.
- **`get_access_context` reports the tier of trial and customer API keys** without spending a trial use, and says when a key is rejected instead of answering "unavailable". Its key lookups count against the same limit as those of any other call.
- **The daily operator report covers a day** and shows each tier's error rate and median time. It asked for one hour and read columns its query does not return; the key count, never real, is gone. An SPF draft withheld after a failed lookup is logged as withheld.
- **`map_compliance` cites the published clause for each control.** NIST 800-177 sections are corrected and the CAA row removed; PCI DSS 6.4.2 is no longer judged from response headers, and 6.4.1 and 11.3.1 are removed; CIS 9.2, 9.3 and 12.1 are removed and 9.5 added; an MTA-STS policy in testing mode is partial, not a pass.

### Removed

- A finished tenant scan no longer sends a copy (domain, grade, score) to the website, where nothing read it. Scans are still saved in the tenant database.
- The phone app's keyless entry point, its internal key and its scan-only internal principal. A bearer holding that key is now refused on every internal route; the other keys and entry points are unchanged.

## [3.134.0] - 2026-12-23

Scans of several domains in one call now use more of a key's daily limits. Scores and findings are unchanged.

### Changed

- `batch_scan`, `batch_scan_start`, `compare_domains` and `prioritize_portfolio_leads` count as one request per listed domain on an authenticated key's per-tool daily limit and daily total. They counted as one call before, whatever the length of the list. A `brand` call to `prioritize_portfolio_leads` counts as 10, the most domains it scans. The limits themselves are unchanged. See [How multi-domain scans count](docs/client-setup.md#how-multi-domain-scans-count).
- A call that needs more requests than are left gets HTTP 429 (`-32029`). It scans nothing, uses nothing up, and the message and `x-quota-remaining` say how many are left.
- Partner keys count per domain on the per-tool limit and still have no daily total. Owner keys stay unlimited. Free and agent keys cannot call these tools. Service-binding calls to `/internal/*` are not counted.
- `npm run generate-report` writes two PDFs from one run: the customer report and an internal sales version. Only the sales version has the revenue estimate. The JSON file no longer has `arrOpportunity`.
- The generated report states how complete the run was, prints evidence in plain words and recommends an action only for sections with results. It lists owned domains at another registrar when both registrars are known, and says that large shared platforms and domains that only have a similar name are left out.
- `BV_MCP_ENDPOINT=local npm run generate-report` runs the same brand audit as the service, instead of a separate copy of the rules.

### Fixed

- `brand_audit_get_report` returns the discovery coverage, performance steps and graph evidence of a target. They came back empty because the nesting limit counted from the outer reply.

## [3.133.0] - 2026-12-23

A monitored domain can send a change alert after this release, because some findings have a new name. Scores move only where noted under Fixed.

### Added

- Three named entry points, `TrackerDoor`, `MobileDoor` and `OperatorDoor`, let other Workers on the same Cloudflare account use the service without an API key. Each serves one path with fixed rights, and access-log rows name the caller. Any Worker on the account can bind to them, so self-hosted deployments must not share the account with untrusted code. API keys and existing bindings work as before.
- `node scripts/operator-door.mjs -- <command>` runs an operator script with no API key: it serves `OperatorDoor` on 127.0.0.1 behind a per-run token until the command ends. The release check, deploy verification, chaos sweeps, report, simulation, Tranco scans and calibration no longer pick an owner key out of `.dev.vars`; a key you pass still works.

### Changed

- `check_spf` now reports SPF syntax errors, an include or redirect target that publishes no SPF, and a redirect to a record that refuses nobody. These are low findings and change no score. When the record has no other finding, the detail names a target that could not be read. `resolve_spf_chain` reports a missing record, duplicate records and an open redirect.
- `check_http_security` says headers are well configured only when scripts are restricted, framing is blocked and `X-Content-Type-Options` is `nosniff`. Otherwise an informational finding names what is missing. `check_ssl` says that HSTS is switched off when `max-age` is 0. Scores are unchanged.
- `analyze_drift` states the age of its baseline and leaves informational findings out of the resolved and new lists. The documentation says that the cached baseline reaches back 5 minutes.
- The certificate index is read only with `BV_CERTSTREAM_ADMIN_KEY`. `BV_INTERNAL_DEV_KEY` is no longer sent in its place. Self-hosted deployments that relied on it must set `BV_CERTSTREAM_ADMIN_KEY` before the deploy.
- Brand audits call a domain owned only on evidence from the brand, from the brand's own nameservers or from the tenant's declared portfolio. App-association files, a published bounty scope and a DMARC report address that both sides confirm count. Nameserver evidence counts when the parent zone delegates the domain to the brand's nameservers and one of them answers for it. Other shared records send the domain to review, with a reason that names them.
- Brand audit reports list indeterminate domains under their own heading and leave them out of the owned portfolio. JSON keys and bucket names are unchanged. The summary metadata gains `classificationRuleVersion`.
- A brand audit watch takes its first result under new classification rules as the baseline without an alert. Later changes alert as before.
- A brand audit watch does not alert because a nameserver check could not run. Findings that depend on the check carry `nameserverCheck`.
- Tenant discovery adds a DMARC report address to a portfolio only when that domain confirms it accepts the reports.
- Brand audit watches of people who sign in through one organization share the limit of 20 active watches. Other callers keep a limit of their own.
- Each scheduled brand audit watch run uses one unit of the monthly brand audit budget. When the budget is spent, the watch pauses and starts again next month, and `list_brand_audit_watches` shows the pause. Watches registered before this release keep running and are not charged. Watches set up on the BlackVeil website use no budget.
- `register_brand_audit_watch` refuses a watch when the plan has no monthly brand audit budget. Self-hosted deployments apply `scripts/brand-audit/sql/0002_watch_quota_identity.sql` once before the deploy.
- The [setup guide](docs/client-setup.md) says how to get each kind of key and that the Worker secret `BV_API_KEY` grants owner access.

### Removed

- `check_realtime_threat_feed` is no longer listed or callable on the public endpoint, because its backend does not serve the lookup. `cymru_asn`, `check_fast_flux` and `check_lookalikes` no longer attempt that lookup. Their own measurements are unchanged.
- The unused scan scheduler and its two cron triggers (every minute and every 30 minutes), with the `SCAN_DISPATCH_ENABLED` and `SCAN_DISPATCH_BATCH_SIZE` settings and the `SCAN_SCHEDULE_DB` and `BV_SCANNER_SLOW_QUEUE` bindings. Scans and weekly portfolio scans are unchanged.

### Fixed

- `check_nsec_walkability`, `check_dnssec_chain`, `check_caa`, `check_srv` and `check_ns` no longer report a failed DNS lookup as a missing record. `check_ns` reports a name that only has IPv6 addresses as resolving.
- `check_txt_hygiene`, `check_mx_reputation`, `check_subdomailing` and the `check_dmarc` report authorisation say a lookup was not checked when the resolver could not answer (SERVFAIL, REFUSED), instead of reporting a clean result or a takeover risk. An IPv6-only mail host is no longer called unreachable.
- `check_dnssec_chain`, `check_nsec_walkability` and `check_dnskey_strength` no longer report a name inside a signed zone as unsigned when it is not a zone of its own. They answer for the zone and name it.
- The nameserver check says how many delegated nameservers were asked directly, and names those that refused or failed the query, those that could not be measured and those that were not asked. When asking them directly gave no result at all, it says that too. Scores, severities and finding titles of existing results are unchanged.
- The SPF record that `generate` drafts no longer absorbs text from other TXT records. It is withheld when the current record cannot be read or is ambiguous, keeps a no-send policy, leaves out terms that receivers ignore, is withheld when it finds a syntax error in the current record, and warns when it leaves out a term it does not recognise, tightens to `-all` or keeps a very broad IP range.
- `prioritize_portfolio_leads` no longer reports DNSSEC as enabled for unsigned zones or zones without a parent DS record.
- `analyze_drift` no longer lists the weaknesses of a lost SPF, DMARC, DNSSEC or CAA control as resolved.
- The username and email investigation tools need the enterprise tier. A developer or partner caller is now refused before any quota is spent, and the refusal names enterprise in its text and in `tier_required`, not developer.
- `@blackveil/dns-checks` 2.15.0 and scoring model 2.10.0 carry the lookup fixes. Names whose lookups fail, and names without NS records that resolve over IPv6 only, can score higher or lower. The population impact is unmeasured. Web consumers need the matching package.

## [3.132.0] - 2026-12-23

### Changed

- Usage limits for callers without a key count an IPv6 network (/64) as one client. IPv4 callers are counted as before. See [client setup](docs/client-setup.md).
- Organisations that connect through enterprise managed sign-in share one set of daily, concurrent and monthly limits across their people. See [enterprise managed auth](docs/enterprise-managed-auth.md).
- `check_subdomain_takeover` accepts only names under the checked domain in `subdomains`. Other names are left out and counted in the result.
- Mail server checks look up at most 30 mail hosts per domain and say so when a list is longer.
- Tenant discovery adds a domain to a portfolio only when the brand itself publishes a link to it. Domains added by discovery are not used as default seeds.

### Fixed

- `@blackveil/dns-checks` 2.12.0 and 2.13.0 report a wildcard DKIM revocation once instead of once per selector, also when one lookup fails. Scoring models 2.7.0 and 2.8.0 can raise the DKIM score of affected domains. The population impact is unmeasured. Web consumers need the matching package.
- `@blackveil/dns-checks` 2.13.1 reads long or malformed records in time proportional to their length. Weights, penalties and thresholds are unchanged.
- Text copied from scanned records loses invisible characters and markup in finding titles, SPF trees, supply-chain results and security.txt values.
- Sign-in with an external identity provider recovers when a shared key download is interrupted.
- DNS names longer than the protocol allows are rejected while a reply is read.
- Tenant scan progress is recorded only on the tenant's own scan cycle.

## [3.131.0] - 2026-12-20

### Changed

- The [setup guide](docs/client-setup.md) takes readers from connecting a client through their first domain check. The [troubleshooting guide](docs/troubleshooting.md) explains streamed responses and separates client setup from operator key rotation.

### Fixed

- DMARC explanations separate published policy from report receipt and delivery outcomes. Rollout plans replace obsolete percentage steps with checks on legitimate senders and restore the saved state on rollback. The `generate` tool withholds DMARC drafts and rollout steps when evidence is incomplete, inherited or conflicting. See the [integrator guide](docs/integrator-guide.md#review-a-dmarc-draft).
- `validate_fix` compares complete decoded SPF and DMARC records with the requested value. It distinguishes a match from a passing control and leaves the match unknown when the local record is ambiguous, inherited or unmeasured. DMARC output omits raw records and reporting addresses.
- `@blackveil/dns-checks` 2.11.0 applies the DMARC version rule in [RFC 9989 §4.8](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.8). Scoring model 2.6.0 can change results for affected records. The population impact is unmeasured. Web consumers need the matching package.

## [3.130.1] - 2026-12-20

### Changed

- The npm descriptions and READMEs explain when to install `blackveil-dns` for the MCP server and CLI and when to use `@blackveil/dns-checks` for application development. Each README links to the other package.
- The DNS checks SDK 2.10.1 documentation explains which checks affect grades. Scoring, checks and connector behavior are unchanged.

## [3.130.0] - 2026-12-20

### Added

- Connector diagnostics distinguish discovery, sign-in challenges and tool outcomes. The activation report excludes notifications and ambiguous session matches.
- Every check result carries a `verdict` (`clean`, `findings` or `not_assessed`) that leads its headline. It is derived from completion status and findings, and `passed` and the score rule are unchanged.
- `check_subdomain_takeover` and the scan's takeover leg sweep up to 100 names from the certificate index in addition to the built-in names. A clean headline says how many names were checked and from where; an unbound or unanswered index falls back to the built-in names and says so.
- The takeover check covers Salesforce Sites, ARIS cloud and Traffic Manager aliases and Azure aliases with a verification record, and reports targets under suffixes that answer made-up names as not assessed by DNS.
- `@blackveil/dns-checks` 2.9.1 → 2.10.0 with `PARITY_CORPUS_VERSION` 2.10.0, and scoring model 2.4.0 → 2.5.0. bv-web-prod re-vendor required.

### Fixed

- The core profile lists only compatible prompt workflows. Connector guidance explains first checks, sign-in recovery and refresh limits.
- DMARC results show the measured policy when available and explain how subdomains inherit it when the optional `sp` tag is absent.
- Benchmark prompts use the scan’s scoring profile. Lookalike findings distinguish similarity from evidence of impersonation.

## [3.129.13] - 2026-12-18

### Changed

- The server now names itself `BlackVeil DNS` in `serverInfo.name`, the overview resource and the sign-in consent page (was `Blackveil DNS`). Nothing compares against the name (#1587).
- The VS Code extension page states which tools need a paid plan, the free-tier limits and the cache times as the code has them, and tells readers to assess only domains they own or have permission to test (#1587).
- The setup guide configures a keyed Claude Code connection with the client's own header option in place of a local bridge, and documents the `X-API-Key` header (#1587).
- The Smithery listing no longer promises higher limits for a key entered there: that key travels in the URL, which the hosted server ignores (#1587).

### Removed

- `public/index.html`, a stale page that nothing served (#1587).

## [3.129.12] - 2026-12-18

### Changed

- The certificate index sidecar now carries a placement hint so its read routes run beside its storage, which is in Oceania. Certificate searches made from far away, such as the hourly monitoring job when it lands in Europe, spent most of their 1.5 second budget on storage round trips and timed out. Takes effect at the next sidecar deploy (#1147).
- The certificate index sidecar now traces 1 invocation in 20. Each trace records where the invocation ran and which region served its database queries, which is how the placement above is confirmed (#1147).

### Fixed

- The internal tool routes now accept tool names up to 64 characters, the limit the tool registry already holds every name to. The old limit was 30, so four registered tools with longer names (`osint_investigate_infrastructure_start`, `osint_investigate_supply_chain_start`, `osint_investigate_username_start` and `discover_brand_domains_findings`) were answered 400 before dispatch when called over the service binding. The public MCP endpoint was not affected.

## [3.129.11] - 2026-12-18

### Added

- An internal, read-only health route reports request and error rates for the public MCP endpoint over 1, 7 and 30 days, for all clients and for the connector directory's own traffic, with the most common failure reasons. It is reachable only through the service binding with the web application's key (#1579).

### Changed

- A POST that fails before a tool or method runs is now counted once as a request and once as an error, with a reason label for each early refusal. Responses to clients are unchanged (#1579).

- A first certificate search for a very busy domain opens fewer index files. When the same name starts the domain's entries in many recent files, the index now keeps that first entry beside its catalog, so a search folds it without opening each file. A file that is opened later is checked against that entry, and the search fails if they differ (#1147).

## [3.129.10] - 2026-12-17

### Fixed

- Certificate Transparency readers now respect longer retry deadlines and resume at the first missing entry. A temporary short response no longer forces small requests when a larger response contradicts it (#1575).
- Certificate searches reject inconsistent index records. Compaction keeps the original data when an input fails validation, and complete reads verify row counts before returning results (#1575, #1576).

### Changed

- For frequently queried domains, the index can defer reads that cannot contribute to the first page. Searches retain the same ordering and pagination when this metadata is missing or stale (#1576).

## [3.129.9] - 2026-12-17

### Fixed

- Certificate searches now limit concurrent index reads. If a later page takes too long, a date-filtered search can resume from the last completed page (#1573).
- When a certificate search hits the page limit, it keeps confirmed links and marks unresolved links as unassessed. Empty or rejected batches leave the index freshness timestamp unchanged (#1573).
- MCP deployment and promotion now find the pinned Cloudflare CLI when npm installs it at the workspace root (#1572).

## [3.129.8] - 2026-12-16

### Changed

- The certificate index can read both plain and compressed queue messages. Writers continue to send plain batches until every consumer supports both formats. Once enabled, compression is used only when it reduces the message size (#1547).
- Updated `tldts` for domain parsing, `marked` for Markdown rendering and `hono` for the WHOIS service (#1559, #1560, #1562).
- Updated the Worker build and test tools, Node.js types, lint dependencies and CodeQL actions. Each Worker keeps its own Wrangler installation (#1557, #1558, #1561, #1563, #1564).

## [3.129.7] - 2026-12-16

### Fixed

- Certificate lookups now use the BlackVeil index across MCP, internal calls, batches and background scans. Discovery can still supplement incomplete coverage with public sources (#1569).
- A cached public result can no longer hide a missing index lookup. Tenant scans honor `force_refresh`, and internal scans respect the web posture setting (#1569).
- Discovery uses the configured Cert Spotter credential and honors rate limits even when a later page is throttled. Source logs now record live index attempts (#1569).

## [3.129.6] - 2026-12-16

### Fixed

- The CLI can restart an interrupted session once during startup or a read, within the original deadline. It never retries a write (#1567).
- A stale session read can no longer erase a newer record. If the server cannot save a shared revocation, `DELETE /mcp` now returns HTTP 503 with `Retry-After` so clients can retry safely (#1567).
- Connector responses respect client preferences for JSON and server-sent events. Clients that request `tools/list` before a session with an unsupported protocol version get guidance to send `initialize` (#1567).
- Error metrics retain JSON-RPC codes for early rejections. DNS diagnostics distinguish cancellations from timeouts, and certificate searches distinguish local cooldowns from provider refusals (#1567).

## [3.129.5] - 2026-12-16

### Fixed

- Clients probing `server/discover` with protocol `2026-07-28` before starting a session now get a hint to send `initialize`. The HTTP 400 response uses JSON when the client explicitly offers both JSON and SSE. SSE-only clients keep their existing format (#1565).
- HTTP error metrics now cover failed stream connections and session termination requests. They distinguish missing sessions from invalid or expired sessions without recording session IDs. Discovery attempts still count toward HTTP and RPC errors where applicable (#1565).

## [3.129.4] - 2026-12-16

### Fixed

- Developer upgrade links for `batch_scan`, `compare_domains` and volume limits now open the Developer access request form. Tools that require separate approval still use the sales contact form (#1555).

## [3.129.3] - 2026-12-16

### Fixed

- The certificate index remembers provider backoff across restarts and advances its cursor only over contiguous entries sent to the queue (#1553).
- ASN lookups share a time budget and count distinct addresses. Supply chain results flag incomplete evidence and withhold hosting attribution when an unchecked address could belong to a CDN (#1553).
- Calls without a tool allowance now return a sign-in challenge or access denial. Exhausting an available quota still returns HTTP 429 (#1553).
- Discovery metrics distinguish live lookups from cached results and record failures seen by callers. Latency alerts use the scheduled UTC window and retain the sample counts behind each percentile (#1553).

## [3.129.2] - 2026-12-15

### Fixed

- Signed-out callers now see how to sign in before receiving plan advice. Connectors still receive HTTP 401 to start sign-in. Signed-in accounts without access still receive HTTP 403 (#1551).
- A verified expired OAuth token prompts a fresh sign-in even when API key validation is unavailable (#1551).
- If a temporary failure prevents the server from reading revocation or entitlement state, the caller can retry with the same authorization code until its original expiry. Only one exchange can succeed (#1551).

## [3.129.1] - 2026-12-15

### Fixed

- The stdio server clears the timeout when a tool call finishes, so closing stdin no longer leaves the process waiting for the 28-second deadline. Requests now require a successful `initialize` handshake (#1549).
- `GET /mcp` and `DELETE /mcp` now return HTTP 400 for an unsupported `MCP-Protocol-Version` before opening a stream or deleting a session. Clients that omit the header can continue to do so (#1549).

### Changed

- Tool discovery and argument validation now use the same input schemas. TypeScript checks that every registered tool has a handler. Tool names, schemas and permissions are unchanged (#1549).

## [3.129.0] - 2026-12-15

### Added

- The certificate-index sidecar (`bv-ct-index`) has a read-only `GET /ops/ledger?days=N` route (N from 1 to 14) that returns its per-day write counts. It answers the admin caller and the main Worker's caller only; every other read caller is refused.
- The Worker (`v3.129.0`) checks the certificate index's write counts once a day, from its 08:00 UTC cron. When yesterday's R2 Class A writes pass 600,000 or its ledger D1 rows pass 2,500,000, it sends one alert naming the day, both numbers and both ceilings. It logs `ct_index_ledger_unavailable` when the sidecar does not answer and `ct_index_ledger_day_missing` when yesterday has no ledger row. It only alerts: it never sets the kill switch.

### Fixed

- The certificate index's daily writes no longer rise while ingest is flat (#1341). The compaction planner chose key-range boundaries partly by a hash of a shard's first key. Such a boundary never went away once made, so every rewrite added more ranges, and each range costs every compaction step at least one output a day. Boundaries are now chosen by position only: after 24 shards, or when a range would pass 750,000 rows. On the catalog of 2026-12-15 that is 1,819 ranges where the old rule gave 8,320. The change takes effect when the sidecar is deployed; lookups do not use these boundaries and are unaffected.

## [3.128.3] - 2026-12-14

### Changed

- A repeat `discover_subdomains` lookup for the same domain is now answered from the cached result for six hours instead of one. Setting `force_refresh` still runs a live lookup, and the seven-day fallback used when every certificate source fails is unchanged. The server instructions now say slower lookups are cached for up to six hours.
- When a request is refused because its `MCP-Protocol-Version` header names a version this server does not support, request reporting now records which kind of value was sent: `2026-07-28`, `older_known` or `other`. The raw header is never stored, and the response to the client is unchanged.

### Fixed

- When identical tool calls arrive together, later callers join the lookup that is already running. If that shared lookup failed, every caller that had joined it reported the failure as its own internal error without measuring anything. Now the first of those callers runs the lookup again and the others join that run. A failure of the second run is still reported, so a genuine fault is not hidden.
- The npm package `blackveil-dns` now has a `description` field. Without one, the npm listing showed the first line of the README, which is an HTML tag.

## [3.128.2] - 2026-12-14

### Fixed

- A `server/discover` request with a supported `MCP-Protocol-Version` header, or none, no longer needs a session. The Worker (`v3.128.2`) answers it with the standard JSON-RPC "Method not found" error and HTTP 200, not a missing-session HTTP 400. It creates no session and is no longer counted as an HTTP failure in request reporting.
- A `server/discover` probe no longer counts toward fuzzing detection. Its "Method not found" answer is a routine step for newer clients, so it writes no unknown-method counter and adds nothing to a caller's fuzzing alert.
- A `server/discover` request that carries an `Mcp-Session-Id` is still validated. An expired or unknown session ID gets the usual HTTP 404, so the client starts a new session.
- A `server/discover` probe at a newer protocol revision that this server does not support still gets HTTP 400 with an Invalid Request error, which tells such a client to fall back to `initialize`. Request reporting still records it as an unsupported protocol version.

## [3.128.1] - 2026-12-14

### Fixed

- When OAuth is available, clients that need to sign in receive a Bearer challenge with discovery metadata and scope. Only rejected credentials receive `invalid_token`. The server accepts Bearer scheme names in any letter case and checks for sign-in before running other calls in a protected batch.
- Authenticated discovery now checks the supplied session ID. Expired sessions return HTTP 404 so clients can start a new session. Discovery without a session ID still works for authenticated clients.
- Token exchange rejects outdated entitlements before issuing a token. Streaming errors retain the request ID, and request reports distinguish tool errors, policy denials and throttling.
- Removed a stray placeholder from the README’s tool overview.

## [3.128.0] - 2026-12-13

### Added

- Streamable HTTP clients can opt into a 12-tool catalog for single-domain work with `/mcp?tool_profile=core`. The default `/mcp` catalog, tool schemas, permissions and quotas are unchanged.

## [3.127.1] - 2026-12-12

- Serve the BlackVeil favicon at `/favicon.ico` so connector directories can display the same icon as the website.

## [3.127.0] - 2026-12-11

### Added

- `correlate_certificates` compares a domain with up to four candidates using shared certificates, sibling certificates and issuance-time proximity from the owned CT index. It reports each signal as observed, absent or not assessed. Shared-certificate evidence covers entries recorded with certificate details since 7 December 2026.
- `count_cohort_fields` summarizes DMARC policy, inbound mail provider and DNSSEC state across finished batch scan jobs owned by the caller. It counts each domain once and reports which results contribute to each share. The public tool count rises to 84.

### Changed

- New batch scan results retain DMARC policy, mail provider, DNSSEC state and resolution status. Older results without those fields are reported as not assessed.
- Date-window CT queries also match a name on its latest recorded certificate issuance date and identify the clock used for the match. The CT index writer records that date only when `LAST_ISSUED` is enabled. The switch defaults to off.
- Release verification also reports whether the corresponding npm package version is published.

## [3.126.0] - 2026-12-09

### Added

- `list_certificates_issued` returns the names on certificates issued for one domain between `since` (inclusive) and `until` (exclusive), read from the owned CT index. Results past the first page are reached with `nextCursor`, passed back as `cursor`; a page that is not the whole answer says `truncated: true`. Paid tiers only, like `discover_subdomains`. The public tool count moves from 81 to 82.
- The answer carries `window.status` (`covered`, `partly-covered`, `not-covered`) and a note. The index is forward-only from 2026-10-17 and holds unexpired certificates only, so an empty result outside coverage reads as not looked at, never as none issued. A failed lookup is an error result, not an empty window.
- The `bv-ct-index` `/enumerate` route accepts `since` and `until` beside `cursor`. A bare `until` date covers that whole UTC day. Each entry then names the clock that matched (`firstSeen`, or `latestCertificate` for a renewed name). Requests without a window answer exactly as before.
- Supply chain reports now include the certificate-log step (`discover_subdomains`), as deep infrastructure reports do.
- `map_supply_chain` recognises the Amazon SES inbound host as an email-receiving provider, and Akamai is named for its nameserver domains.
- Verification TXT patterns for Anthropic and Cloudflare Dashboard SSO.

### Changed

- Report findings keep `query`, `rawAnswer` and `observedAt`. `rawAnswer` is cut after 512 characters with a truncation marker.
- `check_mx` reports an Amazon SES bounce route as an info-level bounce route for a sending service, not as an inbound mail provider; `map_supply_chain` gives it the role `email-bounce-route`.
- The `get_benchmark` description matches its arguments: it takes a scoring profile only.

### Limits

- The CT index keeps one row per name, so `list_certificates_issued` results are distinct names, not certificates. Searching every domain by window is not offered.

## [3.125.3] - 2026-12-08

### Added

- The CT index can correlate certificate issuance across a supplied set of domains. Newly indexed rows retain certificate details to support that comparison.
- The DMARC Worker can use a dedicated internal credential for single-call SPF enrichment.

### Fixed

- CT correlation compares issuance by log observation time so certificates with matching validity start dates alone do not count as shared issuance.

## [3.125.2] - 2026-12-04

### Changed

- Development and CI only: the toolchain moves to Node 26 LTS, TypeScript 7.0.2 (TypeScript 6 is kept for ESLint), Vitest 5.1.2, the `cf` CLI 1.0.0-rc.7 and wasm-pack 0.15.1. The sidecar Workers' build tooling moves with it. `.nvmrc` now names Node 26, and `scripts/worktree-setup.sh` and the release script read it. No tool, scoring or response behaviour changes are intended.
- dns-checks 2.9.1: type declarations are now emitted by TypeScript 7. The exported types and scoring behaviour are unchanged; the scoring-contract hash moves only because it embeds the package version.
- The offline chaos sweep now treats a list tool that refuses every entry inside a successful reply as a rejection, and reports a status or report tool that answers not-found for its placeholder id as having no id, instead of flagging it for review.

## [3.125.1] - 2026-12-04

### Changed

- Runtime dependencies: `tldts` is raised to 7.6.4 and `marked` to 18.4.0. No tool, scoring or response behaviour changes are intended.
- Development and CI only: `wrangler` 4.171.0, `miniflare` 5.20261201.0-beta, `@cloudflare/vitest-plugin` 1.10.3, `eslint` 10.16.0 and `playwright` 1.65.2.

## [3.125.0] - 2026-12-03

### Added

- The DKIM check now publishes the key type and size of every DKIM key record it finds, healthy keys included, as `metadata.dkimKeys` on the check result (dns-checks 2.9.0). Each entry is `{ selector, status: 'assessed', keyType, bits }`. A key that cannot be measured (revoked, no key material, unknown key type, truncated or unparseable) gets `{ selector, status: 'not-assessed', reason }` with no size, so it is never read as a small key. Before, a key size appeared only inside the finding for a weak or unusual key. No score, severity, finding text or check status changes.

### Changed

- Runtime dependencies: `tldts` is raised to 7.6.0 and `marked` to 18.3.0. No tool, scoring or response behaviour changes are intended.
- Development and CI only: `typescript-eslint` 8.74.0, `@types/node` 26.6.11, and the CodeQL action 4.39.5.

## [3.124.1] - 2026-12-02

### Security

- Hono is raised to 4.13.23, which closes three medium-severity advisories the Hono project published on 2026-11-26. Hono is the HTTP framework in front of the Worker, so deploying this release is what picks up the fix. No tool, scoring or response behaviour changes.

### Fixed

- The 15-minute alert check and the daily tier digest now add analytics counts as numbers. The analytics SQL API returns counts as JSON strings, so the sums were joined as text: two events read `outcome_count: 011` and tiers with 34, 3 and 2 calls read `Total: 03432 calls`. Whether an alert fires is unchanged in the cases seen, but titles, severity cut-offs and totals are now correct.

## [3.124.0] - 2026-12-02

### Changed

- Scoring model 2.4.0 (dns-checks 2.8.0): `check_dane_https` reports "DANE for HTTPS not applicable (no web address)" (`info`, score 100) for a domain whose A and AAAA lookups both conclude with no address, and does not send the TLSA lookup. Before, the same domain got "No DANE TLSA for HTTPS" (`low`, 95), or a timeout when its nameservers never answered TLSA. Scores move up only: +5 on `dane_https` for every domain with no A and no AAAA record. A failed or SERVFAIL/REFUSED address lookup keeps today's behaviour. The `check_dane_https` raw resolver now passes the DNS response code through, which the rule needs.
- Same release: `check_dnssec` no longer sends the NSEC3PARAM lookup when the zone has no DNSKEY and no DS. Findings and score are unchanged.
- `scoringModelVersion` and `dnsChecksPackageVersion` both change, so stored scores from before and after are not one series for affected domains. How many scanned domains are affected has not been measured.

## [3.123.0] - 2026-12-01

3.122.2 was version-bumped and never tagged or deployed: this release carries its changes and the removal below, and is the first deployed version after v3.122.1.

### Removed

- `check_dbl` is removed. Its three sources cannot be used: Spamhaus DBL refuses this vantage and its free terms are for non-commercial use, SURBL's usage policy requires an agreement for any product or service that uses its data, and URIBL alone refused the querier with 127.0.0.1. In production the tool returned a score of 85 for clean domains with only one of the three zones answering. A call to `check_dbl` now fails as an unknown tool, and `tools/list` no longer includes it. `check_rbl` and `check_mx_reputation` are unchanged. `scan_domain` never ran `check_dbl`, so no scan score, grade or finding moves and `SCORING_MODEL_VERSION` is unchanged.

### Fixed

- `check_rbl` no longer reports a blocklist's refusal as a listing. A zone that answers `127.0.0.1` or `127.255.255.x` is refusing the query (rate limit, public resolver or unregistered resolver), so it is now shown as "query refused" at `info` and costs no points. When every zone refuses or errors, the result is "not assessed" and is not cached. Other `127.x` answers are still listings. `check_rbl` is not part of `scan_domain`, so no scan score or grade moves.
- `check_lookalikes` and `check_shadow_domains` no longer describe a brand-protection registrar's own defensive registrations as an outside party's when the scanned domain sits on that registrar's own DNS platform (#1291). The platform's nameserver pairs under its four apexes count as one platform, and a typo-close name whose mail goes only to the scanned domain's own exchange there reads as brand-held when both carry the same registrar ID. Those findings say to confirm against your own portfolio and give no takedown advice. The ownership verdict stays `third_party` and no severity or score changes. `check_shadow_domains` looks up registration data only for a scanned domain on such a platform, at most 8 lookups inside a 4 second budget.

### Changed

- Ships dns-checks 2.7.0 (#1481), which moves no score, severity, `passed` or grade. The scoring contract is schema version 2 and also carries `tierSplit`, `thresholds`, the 9-band `grades` table and `categoryTiers`, so its canonical hash changes. The package build now shares code between its entry points. `parseScoringConfig` warns when `tierSplit.hardening` is above 0, and `detectDomainContext` accepts an optional config. Scoring comments and the package README now state the shipped defaults and check counts.

## [3.122.1] - 2026-11-29

v3.122.0 was tagged and never deployed: this release carries its changes and the fix below, and is the first deployed version after v3.121.1.

### Fixed

- `check_ptr`, `check_dane`, `check_svcb_https`, `check_txt_hygiene`, `check_srv` and `check_dnskey_strength`, called directly on a name that does not exist, returned a passing score. They now report that the name could not be assessed, as the other checks already did.
- `check_zone_hygiene` no longer scores missing NS records on a name that is a CNAME or a hostname below an enclosing zone, which has no NS records of its own by design. A delegated child zone that answers with its own NS records is still assessed.

## [3.122.0] - 2026-11-29

### Added

- `analyze_drift` accepts a saved `scan_domain` structured result as its `baseline`, as well as the earlier score shape. The 10 KB request limit still applies: a compact-format result usually fits and a full-format one does not, so a larger result has to be cut down to `domain`, `score`, `grade`, `categoryScores` and each finding's `category`, `title` and `severity`. The agent-workflows guide says so. An ungraded scan is still refused, and so are a saved scan with no findings list and one taken for a different domain. The CLI and the tool now share one converter.
- `compare_baseline` results carry `displayGrade`, the letter `scan_domain` shows for the same scan (`null` when ungraded). A failed `grade` rule now says its letter is on the policy scale and, when the two letters differ, which one the scan displays. The rule, its accepted values, `expected`, `actual` and every pass or fail outcome are unchanged.
- `check_spf`, called directly, returns the SPF record it evaluated as `metadata.spfRecord` (sanitised, at most 512 characters) when exactly one SPF record is published and the check completed. No DNS query was added, and `scan_domain` output is unchanged.
- dns-checks 2.6.0: `check_dmarc` result metadata carries `dmarcRecord` (the record evaluated, at most 512 characters) and `dmarcRuaUris` and `dmarcRufUris` (at most 10 each), all sanitised. The keys are absent when no single record was evaluated. Scoring does not read them, so no score, finding or grade changes.
- The agent-workflows guide lists four more tool chains: a takeover sweep, a registration and hosting pivot, drift over time and compliance evidence. The `initialize` instructions say the server also offers guides as resources and prompts.

### Changed

- `map_compliance` maps SPF, DKIM and DMARC to PCI DSS 4 control 5.4.1 (anti-phishing mechanisms) in place of 8.3.1, which concerns user authentication. For SOC 2, email authentication and DNSSEC now count as evidence for CC6.6 (boundary protection) in place of CC6.1, so SOC 2 has four controls where it had five, and CC6.6 reads partial when any of them is flagged. A domain's SOC 2 passing count and percentage can therefore be lower than in an earlier report. Scores and grades are unchanged.
- `map_compliance` compact output adds the number of partial controls to each framework's summary line when there are any. It used to show only passing controls, so a framework whose controls were all partial read as 0% with no explanation.
- `check_spf` no longer says it lists all IP addresses: it lists the third-party senders and flags broad IP ranges.

### Fixed

- The scoring guide resource described a retired model: a 70/20/10 three-tier split, an email bonus, a verified-critical penalty and only the nine-band grade table. It is now generated from the scoring constants and gives the 75/25 split, the two score ceilings and both grade scales, each labelled with what uses it. Scoring itself is unchanged.
- The checks guide listed subdomain takeover as internal to `scan_domain`; `check_subdomain_takeover` is a public tool and has its own row. The guides and the `initialize` instructions no longer say every check is passive: `check_ns` also queries nameservers directly. `docs/scoring.md` no longer says `analyze_drift`, `map_compliance` and the fix plan use the nine-band scale, and the README no longer calls the scoring engine three-tier.

## [3.121.1] - 2026-11-28

### Changed

- The upgrade prompt on a volume-limit 429 (distinct-domain, daily per-tool and daily per-IP limits) now says the limit was reached and that a higher tier raises it, instead of telling the caller to upgrade to unlock the tool, which was wrong for free tools. The paid-only prompt, the limits and the status codes are unchanged.
- Production config validation (the private-config injector and the `cf` production loader) now stops when `OWNER_ALLOW_IPS` is missing, blank or made only of commas. Runtime tier resolution is unchanged. Operators: set `OWNER_ALLOW_IPS` in the private overlay before the next production deploy.
- `check_root_server_set` no longer names an internal binding in its description.

### Fixed

- `map_supply_chain` preserves full IPv4 and IPv6 literals in NS and MX records, keeping targets with the same final octets in separate rows.
- `brand_audit_batch_start`, `brand_audit_status`, `discover_brand_domains_start`, `batch_scan`, `batch_scan_start` and `compare_domains` returned the thrown error message to the caller on an internal failure. They now return fixed wording and log the detail. Async batch scan failures report `batch_scan_failed`, including when reading a job saved by an older worker. A domain skipped after the scan budget expires still reports `batch_budget_exceeded`.
- Brand audit status, report and discovery results return public failure messages for stored target errors, including records written by older workers.
- `register_brand_audit_watch` returned `Failed to register watch: <error text>` when the database write failed. It now returns `Failed to register watch.` and logs the detail.
- An outage of the infra-probe, WHOIS or certstream sidecar raised no alert, because their callers degrade fail-soft. A tool call whose sidecar request throws or answers HTTP 500 or above now reports a binding-degradation event, which the existing scheduled alert lane counts. 4xx answers, caller aborts and absent bindings report nothing, and tool results are unchanged. Calls through the internal door log a warning only, and the brand-audit pipeline's own sidecar calls are not covered.

### Security

- `register_brand_audit_watch` refuses BlackVeil's own Brand Drift receiver as a `webhook_url`, whatever query string is added, with an invalid-input error. Only the authenticated internal door, which the first-party service uses to register its own watches, may target it. Watches registered before this change are not re-checked.

## [3.121.0] - 2026-11-27

### Changed

- `scan_domain` with `format: "compact"` now trims `structuredContent` as well as the text, for hosts that give the model the structured payload instead of the text. `webPosture` becomes a per-category summary (category, passed, score, the title and severity of each non-info finding, and `checkStatus`/`partial` when the check did not complete). Info findings keep `category`, `title` and `severity` and lose `detail`; none are removed, because the text report omits info findings in every format. Scores, grade, `categoryScores`, `findingCounts`, `checkStatuses`, every non-info finding and all other keys are unchanged. A new `compactDetailOmitted` field says detail was left out and that `format: "full"` returns it. `format: "full"`, callers that send no client type (including the internal service-binding door) and the `buildStructuredScanResult` export are unchanged.
- `explain_finding` called with a `status` that is present but not accepted now returns `Invalid status: "<value>". Use one of: pass, fail, warning, critical, high, medium, low, info.` instead of claiming both parameters are missing. The missing-parameters message is unchanged when a parameter is really absent.
- A URL, email address or `host:port` passed as `domain` is still rejected, now with `Pass a bare hostname such as example.com, without scheme, path, port or user part` instead of a label-syntax error. No input that was rejected is now accepted, and no accepted input is rejected.
- An unknown tool name now ends with `Did you mean: <name>?` when one to three public tools are close (small edit distance, or the same name with a missing or extra `check_` prefix). Suggestions come only from the tools the public `tools/list` shows, never from internal-only tools, and the message still begins `Unknown tool:`.

## [3.120.0] - 2026-11-26

### Added

- `tools/list` marks each paid-only tool with `_meta.paidOnly: true`, derived from the same set the paid-tier gate uses, so an agent on the free tier can tell before calling which tools it will be refused. The field is omitted on every other tool. Which tools are listed, the gate itself and its refusal text are unchanged.
- MCP protocol version `2025-11-25` is supported alongside `2025-06-18` and `2025-03-26`: `initialize` negotiates it when asked, a later request may carry it in `MCP-Protocol-Version`, and it gets the same `structuredContent`-only results as `2025-06-18`. It is now the latest version, so a client that omits `protocolVersion` or asks for an unsupported one is offered `2025-11-25` instead of `2025-06-18`. Nothing in the 2025-11-25 changelog requires behaviour this server lacks: it already answers a bad `Origin` with 403, returns tool-argument errors as `isError` results and sends `serverInfo.description`; tasks, icons, elicitation, sampling tools and SSE polling are optional or client-side.
- `resources/templates/list` returns an empty `resourceTemplates` list instead of "Method not found"; the server advertises the `resources` capability and has only fixed-URI resources.

### Changed

- The `initialize` instructions keep the starting tools and the read-only disclosure, and now also explain the async pattern (start, poll the status tool with the returned handle, fetch the findings or report), that paid-only tools are marked `_meta.paidOnly` and `get_access_context` reports the caller's tier, that `format: "compact"` gives shorter text, and that results are cached unless `force_refresh` is set.
- A request rejected for an unsupported `MCP-Protocol-Version` header now gets an error that names the value received and the supported versions in its message, and echoes the request id when the body is a single request. The HTTP status (400) and JSON-RPC code (`-32600`) are unchanged.
- `check_mx_reputation` and `check_rbl` now describe what each actually queries. `check_mx_reputation` checks up to 3 MX hosts against SpamCop and Barracuda and verifies reverse DNS; it no longer names Spamhaus or SORBS, neither of which it queries, nor says `check_rbl` takes an IP. `check_rbl` says it takes a domain, resolves the MX hosts (or A records) to IPv4 addresses and queries 6 blocklists.
- `discover_brand_domains_start` says to pass the `auditId` it returns as `operationId` to `discover_brand_domains_status` and `discover_brand_domains_findings`.
- `explain_finding` says where its inputs come from (a finding from `scan_domain` or a `check_*` tool) and what it returns.
- `batch_scan`, `batch_scan_start`, `batch_scan_status` and `batch_scan_findings` name each other, the job states, owner scoping, the 7-day result window and what to put in `idempotency_key`.
- Every OSINT start tool names both `osint_investigation_status` and `osint_investigation_report`, and the OSINT and bucket-scan start tools say their handle is valid for 24 hours.
- `check_txt_hygiene`, `check_resolver_consistency` and `check_nsec_walkability` say when to use them and how they differ from their neighbours.
- The shared `format` parameter says `compact` gives less text. The shared `domain` and `force_refresh` descriptions and the scan suffix ("Part of scan_domain.") are shorter, and the bucket and OSINT pollers no longer repeat the watchlist rule that applies to their start tool, so the `tools/list` response stays inside its unchanged size budget (98,234 characters before; 98,479 with the descriptions and the `paidOnly` flags, against a ceiling of 98,500).
- Only description text changed: tool names, argument names and schemas, output schemas, annotations and results are the same.

## [3.119.0] - 2026-11-24

### Changed

- dns-checks 2.5.0: `web_content` reports a cross-origin script or stylesheet from a provider that cannot be pinned with an integrity hash (Cloudflare Web Analytics, Cloudflare Turnstile, Google Tag Manager, Google Analytics) as one `info` finding, "Cross-origin resource from a provider that does not support SRI", instead of the `low` "Cross-origin resource without Subresource Integrity". Any other host, including a look-alike, keeps the `low` finding. `web_content` does not score, so no score or grade moves (scoring model unchanged).
- dns-checks 2.4.0: the rule that restates revoked DKIM keys as `info` on a domain that neither sends nor receives mail now lives in the shared package (`applySilentDomainDkimApplicability` on the `scoring` subpath), and `scan_domain` calls it. `scan_domain` output is unchanged: same findings, severities, detail text and scores. A consumer that uses the package without the hosted scanner's server layer can now apply the same rule; until it does, it still reports those findings as high severity. No scoring model change (scoring model stays 2.3.0).

## [3.118.2] - 2026-11-19

### Changed

- The npm publish workflow now installs the published packages in a clean consumer project and verifies the CLI and stdio MCP server together. It retries temporary registry tarball 404s within a bounded window.

## [3.118.1] - 2026-11-19

### Changed

- Updated Hono, Marked and tldts, along with Playwright, typescript-eslint and the Cloudflare development tools. The four Worker workspaces retain their local Wrangler installs for deployment.

### Fixed

- The npm publish workflow waits up to ten minutes for a published version to become readable before reporting a failure. The first real publish succeeded for both packages but was reported as failed, because `blackveil-dns` took about four minutes to appear and the check gave up after 150 seconds. Release tooling only: no runtime behaviour changes and no score moves.

## [3.118.0] - 2026-11-17

**Operator alerting only**: the daily cron gains two alert-only abuse checks. No tool is added, removed or renamed and no score moves.

### Added

- **Daily abuse watch (operator alerting only).** The daily cron now runs two alert-only checks after the tier digest: sessions whose declared MCP client name matches an operator-supplied watch list (`ABUSE_WATCH_CLIENT_FRAGMENTS`, off when unset), and anonymous callers from one country being refused paid tools at least `ABUSE_WATCH_GATED_REFUSAL_THRESHOLD` times in 24 hours (default 50). Neither check blocks, throttles or changes a tier, and no tool, score or response changes.

## [3.117.3] - 2026-11-17

**Release tooling only**: a fix to the npm publish workflow. No runtime behaviour changes, no tool is added, removed or renamed and no score moves.

### Fixed

- The npm publish workflow passes each tarball to `npm publish` as an explicit `./` path. Its first dry run failed because npm read the bare relative path as a GitHub repository shorthand; nothing was published. Release tooling only: no runtime behaviour changes and no score moves.

## [3.117.2] - 2026-11-17

**Release tooling only**: a workflow that can publish the npm packages with trusted publishing. No runtime behaviour changes, no tool is added, removed or renamed and no score moves.

### Added

- A manually dispatched workflow, `.github/workflows/npm-publish.yml`, that publishes `@blackveil/dns-checks` and `blackveil-dns` to npm with OIDC trusted publishing: no npm token is used, and npm records a provenance attestation for each package. It runs only when dispatched on a release tag, defaults to a dry run, and waits for the `production` environment approval before publishing. No runtime behaviour change, and no score moves. It has not yet been run against the real registry.

### Changed

- The README and `docs/client-setup.md` no longer say the npm package is frozen at 2.13.0; they say npm can be behind this repository and how to check.

## [3.117.1] - 2026-11-17

**One field reads correctly for wildcard certificates**: `check_ssl` keeps the asterisk in a wildcard served certificate's subject. No tool is added, removed or renamed and no score moves.

### Fixed

- `check_ssl` no longer shows a wildcard served certificate's subject as `CN= .example.com`. The asterisk of a wildcard common name is kept in `metadata.servedCertificate.subject`, so it reads `CN=*.example.com`. Only the first such asterisk is kept; every other asterisk and all other markup in the name is still replaced, and the issuer is unchanged. The field is unscored, so no score moves.

## [3.117.0] - 2026-11-16

**One tool reports more**: `check_ssl` now also reports the certificate a host actually serves. No tool is added, removed or renamed and no score moves. The new field needs the `bv-infra-probe` sidecar redeployed from this version (`npm run deploy:infra-probe`).

### Added

- `check_ssl` now also reports the certificate a host actually serves. Until now its issuer and expiry came only from Certificate Transparency logs, which describe the most recently logged certificate: the next one whenever a renewal has been issued but not deployed, and another authority's whenever a host is moving between them. The new `metadata.servedCertificate` field carries the issuer, subject, validity dates, expiry band, serial and SHA-256 fingerprint read from a direct connection to port 443, and the text output gains a "Served certificate" section beside the logged one. The existing `metadata.certificate` field is unchanged. The field is always present on a direct `check_ssl` call: when the certificate could not be read it says `status: "not_assessed"` with a reason (for example the host has no public address, the network cannot be connected to directly, or the server only negotiates TLS 1.3, whose certificate is encrypted in transit). It is unscored and adds no finding, so no score moves. `scan_domain` does not request it (#1424).

  The connection is made by the `bv-infra-probe` sidecar, so the field reads `probe_not_configured` on a deployment without that sidecar and `probe_unavailable` until the sidecar is redeployed from this version (`npm run deploy:infra-probe`).

## [3.116.2] - 2026-11-16

**One tool compares TXT records more accurately**: `check_resolver_consistency` no longer reports identical TXT records as differing. No tool is added, removed or renamed and no score moves.

### Fixed

- `check_resolver_consistency` no longer reports identical TXT records as differing when a record contains a backslash or a quote. A quote-wrapped answer is in presentation format, so its interior escapes are now undone after the outer quotes are stripped; a bare answer is left as it is. This also stops a quoted value and a bare value that differ only by a doubled backslash from reading as the same record. The tool is unscored, so no score moves (#1427).

## [3.116.1] - 2026-11-16

**One tool names providers more accurately**: `map_supply_chain` no longer merges unrelated operators under a shared registry suffix. No tool is added, removed or renamed and no score moves.

### Fixed

- `map_supply_chain` no longer names a provider after a shared registry suffix. A name-server or mail host under a suffix that was missing from a hand-kept list (`net.pk`, `gov.pk`, `gc.ca` and others) was reported as the suffix itself, so unrelated operators such as `ntc.net.pk` and `cyber.net.pk` were merged into one provider named `net.pk`. The parent is now found with the ICANN section of the Public Suffix List, which the repo already uses elsewhere, and the hand-kept list is removed. Hosts the old list covered, cloud hosts such as `amazonaws.com`, and IP addresses resolve as before. The tool is unscored, so no score moves (#1423).

## [3.116.0] - 2026-11-16

**One argument is validated more strictly**: a `candidate_domains` list with a reserved or malformed entry is now refused. No tool is added, removed or renamed and no score moves.

### Changed

- `candidate_domains` on `discover_brand_domains`, `discover_brand_domains_start`, `brand_audit_single` and `brand_audit_batch_start` is now validated entry by entry with the same rules as a `domain` argument. A list that names a reserved hostname, an IP literal or a malformed name is refused with `Invalid candidate_domains.<n>: each entry must be a public domain name`; before, such entries were accepted and silently ignored. Ordinary, uppercase and trailing-dot names are accepted as before. No score moves.

### Fixed

- `GET /internal/analytics/usage` accepts `?source=binding`, so calls that arrived through the bound door can be selected on their own. Before, that value was treated as no filter. `?source=public` still returns default-handler rows only; the unfiltered answer already grouped bound-door rows separately.

## [3.115.0] - 2026-11-15

No tool is added, removed or renamed, no argument schema changes and no score moves.

### Added

- A named Worker entry point, `BoundPublicDoor`, so another Worker on the same Cloudflare account can call `/mcp` over a service binding under its own API key instead of the public address. It serves `/mcp` only and answers 404 for every other path, including `/internal/*`; it serves GET, POST and DELETE and answers 405 for any other method, so it answers no CORS preflight. A call with no key or a wrong key gets 401, because a bound call carries no client IP address to rate-limit by; a `cf-connecting-ip` header set by the calling Worker is dropped. On `get_access_context` a caller the read-only key lookup cannot authenticate also gets 401 (the public address answers 503 there), so over this door that diagnostic works only for static keys and OAuth tokens. The door has its own key-resolution rate limit, separate from the one that public requests with no client IP share. Its access-log rows are written with `source = 'binding'`, so they are not counted by the public-door client-IP audit. The default handler, the public address and `/internal/*` are unchanged. No tool is added or removed and no score moves. Not yet exercised over a real binding on a deployed Worker.

### Fixed

- `/internal/*` parameter validation (SQ-549): `GET /internal/trial-keys` answers 400 `Invalid limit` for a `limit` that is not a positive integer (a value above 1000 is still clamped), and `/internal/analytics/forensics` and `/internal/analytics/erase` answer 400 `Invalid ip_hash` or `Invalid key_hash` for a value that cannot match the stored access-log shape, before any SQL is prepared. Callers that send well-formed values see no change.

## [3.114.0] - 2026-11-14

**This release moves scores up**: scoring model 2.2.0 to 2.3.0 and dns-checks 2.2.0 to 2.3.0. No tool is added or removed and no argument schema changes.

### Changed

- Scoring model 2.3.0 (dns-checks 2.3.0): a DMARC record that publishes aggregate reporting (`rua=`) without a forensic address (`ruf=`) no longer loses 5 points. The finding "No forensic reporting configured (ruf= absent)" is still reported, with the same title, at `info` instead of `low`. A forensic address is optional, and a forensic report carries content from a real failed message, so a sender may decline it for privacy. Scores move up only: +5 on the `dmarc` category for every such domain.
- Same model change: "Limited DMARC failure reporting coverage" (`fo=0`) is `info` when no `ruf=` address is published, because the tag then has no effect, and stays `low` when one is. A record with `rua=`, `fo=0` and no `ruf=` moves +10 on `dmarc`.
- `scoringModelVersion` and `dnsChecksPackageVersion` both change, so stored scores from before and after are not one series for affected domains. How many scanned domains are affected has not been measured.

## [3.113.0] - 2026-11-13

Follow-ups to the v3.112.0 readiness release. **This release moves scores**: scoring model 2.1.0 to 2.2.0 and dns-checks 2.1.1 to 2.2.0. No tool is added, removed or renamed and no argument schema changes.

Behaviour to plan for before deploying or integrating:

- A category whose DNS lookup was never answered is now excluded from the score and the remaining weights are renormalised, where it was scored before. The direction is up or neutral for the affected domains. How many scans this touches is not measured against the corpus. Treat the scoring model change as a break in any stored trend.
- Callers below partner tier who omit `discovery_mode` on a brand audit get classic discovery when the operator default is `tiered`.
- Two new Worker secrets are optional and off by default: `OAUTH_SIGNING_SECRET_PREVIOUS` and `WATCH_WEBHOOK_SIGNING_SECRET`. Neither is required to deploy.

### Added

- Optional `OAUTH_SIGNING_SECRET_PREVIOUS` secret. During a rotation it lets access tokens signed with the retired secret keep verifying (verify only; nothing is ever signed with it), so replacing `OAUTH_SIGNING_SECRET` no longer signs every customer out at once. The current secret is tried first; every other check (algorithm, expiry, issuer, audience, token version, revocation) is unchanged. Unset, blank, shorter than 32 bytes, or equal to the current secret means rotation is off (the last two log one fixed-token warning per isolate). The operator runbook has the procedure, and says not to use it when the current secret may be compromised. (SQ-586)
- Optional origin signatures for brand-audit watch webhooks sent to caller-supplied URLs. When `WATCH_WEBHOOK_SIGNING_SECRET` is set (32+ bytes, distinct from every other security secret), each delivery carries `X-Blackveil-Signature: t=<unix seconds>,v1=<hex>`, an HMAC-SHA256 over `<t>.<exact body bytes>` keyed by a per-watch secret derived from the server secret and the watch id. Nothing is stored per watch and there is no schema change. With the secret unset, deliveries are sent exactly as before. (SQ-587)
- `register_brand_audit_watch` returns that per-watch secret once, as `signingSecret`, for a watch with a `webhook_url`. `list_brand_audit_watches` never returns it. Watches registered before the secret was set are signed once it is set; their owners re-register to obtain the secret. Receiver verification steps are in `docs/design/brand-audit-watch-webhook.md`. (SQ-587)

### Changed

- Scoring model 2.1.0 to 2.2.0 and dns-checks 2.1.1 to 2.2.0. The scoring model entry also records the `http_security` change that shipped in dns-checks 2.1.1 with v3.112.0: an HTTP status 0 or 5xx answer is unmeasured and excluded from the score. No weight, tier, grade band, severity penalty, missing-control rule or profile-detection rule changed. (SQ-573)

### Fixed

- `check_dane_https`, `check_svcb_https` and `check_ptr` no longer report a missing record when the resolver failed to answer. A SERVFAIL or REFUSED answer for the TLSA, HTTPS, MX or mail-host A lookup now produces an inconclusive result (`errorKind: dns_error`) that scoring excludes, instead of "No DANE TLSA for HTTPS", "No HTTPS record found", "PTR not applicable (no inbound mail)" or "Mail server IPs unresolved". Answered NOERROR-empty and NXDOMAIN lookups keep their findings and scores. (SQ-573)
- `check_bimi` no longer reports a published BIMI record as "ineffective (DMARC not enforcing)" when the `_dmarc` lookup itself went unanswered; it reports the prerequisite as not determined. (SQ-573)
- `brand_audit_single` and `brand_audit_batch_start` no longer reach tiered discovery for callers below partner tier when `discovery_mode` is omitted and the operator default `BRAND_AUDIT_DISCOVERY_MODE_DEFAULT=tiered` is set. An omitted argument from a lower tier is downgraded to `classic`, and the cache key and queued message carry the mode that actually runs. An explicit `discovery_mode: 'tiered'` from a lower tier is still refused with the existing error. (SQ-584)
- `osint_investigate_*_start` and `scan_buckets_start` retry the ownership-record write once before failing, so a single transient KV error no longer discards an upstream job that was already created. (SQ-585)
- A `deep_infrastructure` start whose remembered-target write fails after one retry now flags it with `ctTargetNotRemembered: true` on the start result, instead of silently losing the report's CT-discovery composition. (SQ-585)
- The "not owned" refusal from `osint_investigation_status`, `osint_investigation_report`, `scan_buckets_status` and `scan_buckets_findings` is marked `partial`, so a transient owner-record read failure is no longer served from the poll cache. (SQ-585)

## [3.112.0] - 2026-11-13

Production-readiness release. No tool is added or removed and no argument schema changes. Scoring model 2.1.0 is unchanged; dns-checks moves to 2.1.1, and one check now abstains where it used to score (see Fixed).

Behaviour to plan for before deploying or integrating:

- An API key that cannot be validated because the entitlement backend is failing now gets `503` with `Retry-After: 5` instead of `401`.
- Recon jobs started before this deploy, and jobs older than the 24 hour owner-record lifetime, can no longer be polled.
- A multi-domain call writes up to 10 access-log rows instead of one.
- The scan-path canary can page once the alert webhook and analytics credentials are configured.

### Added

- A scan-path canary on the existing 15-minute cron: one cache-bypassing `scan_domain` of a fixed control domain (default `blackveilsecurity.com`, override `SCAN_CANARY_DOMAIN`, disable with `SCAN_CANARY_ENABLED=false`). It pages critically on the second consecutive unhealthy run (threw, timed out, ungraded or too little evidence), suppresses repeats, and sends a recovery notice on the first healthy run, so a scan path broken end to end is caught even when traffic is below the alert lanes' sample floor. It never asserts a score or grade and logs its outcome every tick. Both variables are documented in `docs/operator-runbook.md` (SQ-570).
- The MCP host answers `GET /.well-known/security.txt` with a 302 redirect to the canonical security.txt on the main site, so the disclosure contact is discoverable on this host without a second copy that could go stale (SQ-571).
- New `docs/integrator-guide.md` covers version stamps, partial scans, batch and asynchronous jobs, quotas, authority to scan, and error handling. The README, the support page and the client setup guide link to it, and the README and support page link the public terms of service (SQ-572).

### Security

- The recon job poll tools (`osint_investigation_status`, `osint_investigation_report`, `scan_buckets_status`, `scan_buckets_findings`) answer only when an owner record exists and names the caller. A missing record, a failed KV read, an absent KV binding or a missing caller identity gets the same "not owned by this principal" response as an ownership mismatch, so a job id can no longer be polled by a caller who never started it. A start tool that cannot store its owner record reports a failure instead of returning a job id nobody could poll (SQ-566).

### Changed

- `map_compliance` carries a fixed `scopeNotice` on every result, in both the text output and the structured output, stating that the mapping reflects only what is observable from public DNS and HTTP, indicates control posture for the listed control ids, and is not an audit, certification or attestation. Totals and per-control verdicts are unchanged (SQ-569).
- `check_resolver_consistency` no longer reports three or more distinct answer sets as suspected poisoning. Two or more distinct sets are reported as divergent answers with the cause not established, because answer-set count alone cannot separate geographic steering, rotating pools, propagation and an integrity problem. The `SUSPICIOUS` status remains for compatibility but answer diversity alone no longer emits it (#1401, #1404).
- The "What the hosted server logs about you" section of the client setup guide separates the aggregate analytics events (which carry only a non-cryptographic domain fingerprint) from the operator access log (which stores the scanned domain in plaintext next to a truncated credential hash), and says that unauthenticated rate-limit counters use the client IP in short-lived keys. It states the retention default, the optional archive, and what the erase path covers. The code did not change (SQ-572).
- The operator runbook's rollback section covers Durable Object state, points to the staged deploy scripts, and lists the stores that have no documented backup (SQ-572).

### Fixed

- An opaque API key whose entitlement lookup could not be answered (backend error, timeout, 5xx or unreadable response) gets a retryable `503` with `Retry-After: 5`, the same response the OAuth storage-outage path already gives, instead of a `401` that made clients discard a good key. The request is still refused at every tier, no stale entitlement is served, and the outage is never cached (SQ-565).
- A backend answer of 401, 403, 404, 408 or 429 to that lookup describes the backend or the internal channel, not the customer key, so it is treated as the same outage. The only definitive "no entitlement" answer is a successful response carrying `tier: null`; any other rejecting status still yields `401`. Each outage writes one structured `validate_key_unavailable` warning carrying only a fixed reason token (SQ-578).
- `batch_scan_status` and `batch_scan_findings` report an async batch job as `failed` (with `error: "consumer_abandoned"`) when it is still queued or running but has not been updated for 12 minutes. Previously a job whose consumer was killed on every delivery stayed `running` until its result expired (SQ-564).
- `batch_scan_start` applies the same stale-job deadline when an idempotency key is reused, so a new job starts instead of handing back a dead one. A live job inside the bound is still replayed (SQ-577).
- The scan-level cache key (and the per-check in-flight key) carries a `:tls-probe` segment when the caller's tier is probe-eligible and the TLS probe binding is bound, so an anonymous caller is no longer served a result computed for a paid tier within the 5-minute TTL, and the reverse. No score, grade, TTL or tool output field changes (SQ-567).
- A multi-domain tool call (`batch_scan`, `batch_scan_start`, `compare_domains`) writes one `mcp_access_log` event per distinct domain, capped at 10, instead of only the first (SQ-568).
- `check_http_security` (dns-checks 2.1.1): an HTTP server error (status 0 or 5xx, including on the GET fallback) is reported as an inconclusive finding with `errorKind: 'http_server_error'` and the category is left out of the score. Previously such an answer was scored without any header evidence. This can move the score of a domain whose site is answering 5xx at scan time (#1402, #1404).
- The sidecar freshness deploy gate ignores test-only commits, so a sidecar test change no longer blocks `deploy:prod` (#1400).
- The scan-path canary loads the scan engine at run time, so importing `src/scheduled.ts` from Node-project tests no longer pulls in the scan graph (SQ-581).

## [3.111.4] - 2026-11-13

Operations patch release; no tool, argument-schema, scoring or runtime behaviour changes. This deploy moves the access log to its own database.

### Changed

- The `mcp_access_log` store moves from the decommissioned `bv-intelligence` database to `mcp-access-log-v1`, which bv-mcp owns (SQ-187, `docs/operator-runbook.md` §3a). The binding name `INTELLIGENCE_DB` and the schema are unchanged; existing rows were copied with their ids before this deploy.

### Fixed

- The access-log cut-over tool (`scripts/access-log/copy-from-intelligence.mjs`) now copies strings that contain a NUL character exactly, as a UTF-8 blob cast to text, instead of aborting the copy (#1398).
- A wall-clock test of the CT-index tailer's fetch phase no longer fails on slow CI runners (#1395, #1396).

## [3.111.3] - 2026-11-12

Deploy-tooling patch release; no tool, argument-schema, scoring or runtime behaviour changes.

### Changed

- `npm run deploy:prod` now refuses to deploy without the `KV_ENVELOPE_KEY` secret. OAuth is enabled in production, and OAuth codes and trial keys are envelope-encrypted in KV with this key; it is added to the deploy's required-secrets list in both the Wrangler and `cf` deploy paths (#1391).
- `wrangler.private.example.jsonc` now declares the bindings that the owner-only deep `/health` check expects when `REQUIRE_PRODUCTION_BINDINGS=true` (tenant registry, brand-audit database, reports bucket and queues), plus the async batch queue, with a dead-letter queue on every consumer. An overlay copied from the old template reported `degraded` (#1391).

### Added

- `npm run check:live-binding-drift`, a read-only operator check that compares the reviewed config (public `wrangler.jsonc` plus the private overlay, merged as the deploy does) with every version in the live deployment. It reports missing, unreviewed or changed bindings, changed var values and absent required secrets without printing values or resource ids, and exits 2 rather than reporting clean when it cannot read the live deployment (#1393).

## [3.111.2] - 2026-11-12

Description-only patch release; no tool, argument-schema, scoring or runtime behaviour changes.

### Changed

- The public `tools/list` response is about 10% smaller (109,105 to 98,201 characters of compact JSON), which lowers the context cost for clients that load the full tool list. Tool descriptions are capped at 400 characters and parameter descriptions at 100; the shared `domain`, `force_refresh` and `format` parameters use one short description each. Tool names, argument schemas, output schemas and annotations are the same (#1389).
- A new audit, `test/audits/tool-list-weight.audit.test.ts`, pins the total size and both caps so the list cannot regrow unnoticed (#1389).

## [3.111.1] - 2026-11-11

Dependency-only patch release; no tool, scoring or runtime behaviour changes.

### Changed

- Bumped the pinned CodeQL actions from 4.39.1 to 4.39.3 (#1385).
- Bumped the ESLint development dependency from 10.13.0 to 10.14.0 (#1387).

## [3.111.0] - 2026-11-10

### Fixed

- Access-log archive objects are now named by the first and last row id of each page, so later cron runs in the same UTC day no longer replace objects whose rows were already deleted from D1 (SQ-551).
- A tool name that is not registered, including one longer than 100 characters or a name such as `constructor`, is answered as an unknown tool before any quota call. Previously an over-long name made the quota coordinator reject the request and counted toward opening its circuit breaker. The auth-resolution limiter key is now a fixed length, so long IPv6 client addresses no longer do the same (SQ-552).
- Errors that escape a route now return the JSON-RPC `-32603` body through `app.onError`; the previous catch-all middleware never ran. `prompts/get` with missing or invalid arguments returns HTTP 400 / `-32602`. `/badge/:domain` validates the domain before spending any counter and sends `Cache-Control: no-store` on non-200 badges. Brand-audit legacy-owner reconciliation matches the normalised tool name (SQ-553).
- OAuth: a registered client record older than 30 days has its one-year lifetime renewed on a successful authorization-code exchange. In the `jwt-bearer` grant the assertion id is claimed immediately before signing, so a 503 raised earlier in minting leaves the assertion reusable (SQ-554).
- Async batch scans: a duplicate delivery under a fresh lease is retried after the remaining lease, a scan that fails on its final attempt is recorded as `failed`, and a job that is not yet readable is retried before being dropped (SQ-555).
- `analyze_drift` with `baseline: "cached"` measures the current side with a fresh scan; it used to compare the cached scan with itself. `map_compliance` no longer counts a category the scan cannot produce, so SOC 2 CC6.6 and CIS 12.1 can pass. `compare_baseline` reports a failure whenever a rule is violated, even if another rule could not be evaluated. Percentile rank uses the nearest lower populated bucket (SQ-557).
- The scheduled-scan dispatcher (dark) refuses to claim schedule rows while the queue consumer cannot accept its message, and logs `scan_dispatch_no_compatible_consumer` (SQ-558).
- The infra-probe sidecar answers a non-object JSON body with 400. Tenant cycle-alert highlight titles are clamped to the schema limit (SQ-559).
- `tools/call` validates the session before spending any counter, so a call with a missing or stale session costs nothing and still receives 400 / 404. Unauthenticated calls are checked against the minute and hour limits before the daily caps, so a rate-limited call no longer consumes daily allowance. Authenticated per-tool and all-tools daily counters are consumed only after a concurrency slot is held; a concurrency 429 therefore carries `retry-after` but no `x-quota-*` headers. A `tools/call` notification spends no daily quota (SQ-560).
- A direct `check_*` call and a concurrent `scan_domain` for the same domain no longer share one in-flight run, so each caller gets the result of its own options and time budget (SQ-561).

### Changed

- dns-checks 2.1.0 and scoring model 2.1.0: see `packages/dns-checks/CHANGELOG.md`. `check_spf` reads inherited DMARC policy for subdomains and treats a failed DMARC lookup as unmeasured; `redirect=` beside an `all` mechanism is not counted; TLS-RPT records are selected individually; 3072-bit RSA DKIM keys are recognised (SQ-556).

## [3.110.1] - 2026-11-10

### Fixed

- `get_access_context` is now rate limited per client address (60 per minute, 600 per hour). The diagnostic returned before every other limiter, so repeated calls were unmetered. Excess calls get HTTP 429 with `retry-after`; the limit is held in memory per Worker instance so the path still performs no storage writes (#1382).

## [3.110.0] - 2026-11-08

### Added

- `get_access_context` reports effective authentication tier, owner-IP-gate disposition, owner verification, a keyed pseudonymous principal reference, server version and observation time. It performs no target checks or quota, session, cache or job writes; unreadable authentication remains unavailable rather than falling back to free scanning (#1380).

### Fixed

- Read-only JWT authentication uses explicit coordinator peek operations without version seeding, expired-marker cleanup or legacy-state migration. Unsupported coordinator versions fail closed without retrying mutating operations. Mixed diagnostic batches are rejected before authentication (#1380).
- MCP POST transports reuse one bounded body read. Malformed and oversized bodies are rejected before stateful authentication, preserving the SSE error envelope and preventing ordinary request logging on that path (#1380).

### Changed

- Updated Cloudflare development tooling while preserving four workspace-local Wrangler installations. Root Wrangler 4.156.1 and the Vitest plugin 1.4.12 use their matching Miniflare/Workerd pair; workspace Wrangler 4.155.0 and the existing `cf` tooling retain their respective compatible runtime pairs. The patched Zod override is preserved (#1374).
- Adapted the cron test ExecutionContext fixture to the newer Workers types without raising the test-error baseline (#1374).

### Security

- Patched nested development-tool Undici copies to 7.30.1 through explicit parent overrides and lockfile regeneration, preserving the compatible Cloudflare runtime pairs.

### Availability

- This tag and GitHub Release do not deploy the hosted Worker or publish MCP Registry metadata. Hosted rollout remains a separate operator step. Scoring behavior and dns-checks 2.0.0 are unchanged.

## [3.109.1] - 2026-11-05

Dependency-only patch release; no tool, scoring or behaviour changes.

### Changed

- Bumped runtime dependencies `hono` 4.13.14 → 4.13.16 (Worker and `bv-whois`) and `marked` 18.1.1 → 18.1.2 (#1375, #1376).
- Bumped dev dependencies `typescript-eslint` 8.72.0 → 8.72.1 and `@types/node` 26.6.5 → 26.6.6 (#1377, #1378).

## [3.109.0] - 2026-11-04

### Changed

- **Scoring model 2.0.0 (score semantics change).** `@blackveil/dns-checks` moves to 2.0.0. The default tier split is core 75 / protective 25 and the hardening tier is empty: every former hardening category is now a protective category with an explicit per-profile importance, and the hardening pass-rate pool is removed. The flat verified-critical overall penalty and the email bonus are off by default (config keys remain and explicit overrides still apply). The 64 critical-gap and 94 partial-enforcement ceilings, the evidence gate, UNGRADED abstention and profile detection are unchanged. Most scores move down by a few points: the old hardening pool credited almost every domain in full, and its points are now earned at each domain's real pass rate on weighted categories. Domains that also received the email bonus move further. Some domains near a grade boundary change letter grade, including some at the bottom of D that now grade F. See `docs/scoring.md`.
- `scan_domain` and `batch_scan` no longer apply the MCP-only post-scoring interaction-penalty layer; the returned score and grade equal the `@blackveil/dns-checks` package output. `interactionEffects` is retained in the output contract but is now always `[]`.

## [3.108.4] - 2026-11-03

### Fixed

- `check_agent_discovery` now also queries the DNS-SD name `_<protocol>._agents.<domain>` (mcp, a2a and https, or only the requested protocol). Before this change a live, DNSSEC-signed record at `_mcp._agents.agenticweb.wiki` (measured 2026-11-04 via Cloudflare and Google DoH) was reported as "No BANDAID agent-discovery records found" with `passed: true`, score 100 and `confidence: deterministic`. An empty read is now titled "No agent-discovery records observed", is scoped to the names queried, and is declared `confidence: heuristic`. The tool is not part of `scan_domain`, so no scores change.
- Reject the PUT-resilient fixed-eight CT trial at its pre-full entry gate: the queue observation reported backlog count 4 instead of the required zero, and no peak benchmark requests were made. This supplies no latency result and does not establish a runtime failure. Restore source/configuration/tests to the matched quarter-hour baseline while preserving the independent six-slot reader fix. The actual quarter-hour trigger was restored at 2026-11-03 06:44:13.345 UTC; At source-restoration preparation (06:47 UTC), native baseline-version restoration was pending until after the full propagation interval ending 06:59:13.345 UTC; consult #1147 for subsequent serving-state verification. The candidate is not retained or accepted; prior trial history and cost limitations remain (#1147).

- Reject the size-aware five-minute CT candidate after its 2026-11-03 04:17 UTC full plan (109 jobs over 2,450 inputs) recorded a compact-queue exception. All 109 unique full-plan jobs ultimately applied, including the affected job on retry (10 outputs, 20 reported GETs), but the unchanged error-free recovery gate failed; no peak benchmark requests were made and latency remains unmeasured for this trial. Restore matched quarter-hour source/configuration and invocation-time T0 eligibility with a ten-minute floor. The actual quarter-hour trigger was restored at 04:22:28.790 UTC, and post-restore readbacks at 04:37:51 UTC verified the known baseline version at 100%, quarter-hour triggers and unchanged main MCP, retaining the current-secrets platform guard. Authenticated dashboard evidence classifies both recorded errors as PUT InternalError code 10001; the underlying cause and cost attribution remain unverified. Preserve earlier rejected trials and the independent six-slot reader fix (#1147).
- Owned CT index read/decode preparation shares its six-slot bound across the initial catalog scan and its single retry, including abandoned reads (#1147).
- Reject the phase/coalescing experiment after its peak gate failed with 2/28 HTTP 503 responses and p95 1594.84 ms; restore UTC-aligned T0 windows and creation-hour grouping. The quarter-hour trigger, fifteen-minute width and existing limits are preserved. Live latency acceptance remains open (#1147).
- Reject the D1-statement-clock/two-minute-floor CT candidate after its peak returned 27/28 HTTP 200 responses, one HTTP 503 timeout and p95 1418.15 ms. Its full recovery applied all 102 jobs over 2,183 inputs and drained the compact queue, but the unchanged all-success gate failed. Restore invocation-time T0 catalog timestamps and the ten-minute age floor; preserve the independent six-slot reader limiter, calendar windows, grouping and cadence. The prior production version was verified restored at 100%; main MCP settings remained unchanged. Live latency acceptance and cost attribution remain open (#1147).

## [3.108.3] - 2026-11-02

### Fixed

- Silent-domain revoked DKIM findings become informational and not applicable. Scoring model 1.42.0 records the score-bearing scan post-processing change: profiles with nonzero DKIM weight can gain score or grade; default web-only scoring is unchanged. Standalone checks and dns-checks 1.62.2 shipping inputs are unchanged.
- Owned CT index reads defer later runs' block indexes in bounded batches and prepare required blocks in completion order, preserving merge order, cursor behavior and catalog-swap retries while reducing metadata transfer and head-of-line stalls. API deadlines and six-slot read/decode bounds remain unchanged. Production consumer activation still requires both runbook gates.
- Private assessment runners adopt the reporting contract with bounded captures, immutable diagnostic receipts and withholding after newly observed rate limits. Offline reconciliation preserves the original receipts; capped sitemap reviews remain explicitly deferred.
- CT compaction benchmarking can measure the exact production windowed reader and shared memory budgets; serial-block and whole-object comparisons remain separate diagnostics with their original receipts. Production acceptance thresholds are unchanged.
- CT compaction retains paired fifteen-minute windows and quarter-hour planning after the approved five-minute pilot missed its all-success latency gate. Transitional five-minute cron events are handled during rollback propagation without enabling extra hourly work. The ten-minute age floor and job/memory caps are unchanged. Plain codec fields avoid unnecessary escape-regex work without changing validation or format. Consumer activation is separately authorized and does not establish latency acceptance.

### Changed

- Tool registration and direct dispatch, scan orchestration, MCP telemetry/access logging and ownership attribution are split into focused modules while retaining their existing exports and behavior. Brand-audit dependency parity now checks its own registry entry so an identical forwarding line from another tool cannot mask a missing dependency.

## [3.108.2] - 2026-11-02

### Fixed

- `scan_domain`: a domain with a null MX and an SPF policy that authorizes no sender (`v=spf1 -all`) neither sends nor receives mail, so revoking every DKIM key (`v=DKIM1; p=`, often a wildcard `*._domainkey`) is the correct posture for it. The dkim category was already N/A for such a domain, but "DKIM keys revoked" (or a per-selector "Revoked DKIM key") was still listed as HIGH. Those findings are now `info` and marked not applicable. Correction recorded in v3.108.3: report-level N/A does not exclude DKIM from canonical scoring, so nonzero-weight profiles can gain score or grade. A usable key keeps its rating, including a weak one, and so does a domain that receives mail or authorizes a sender.

### Changed

- Internal refactor, no behaviour change: oversized source files are split into smaller sibling modules, and each original path still exports every name it did before.
  - `src/tools/scan/post-processing.ts`: mail applicability, CDN heuristics, provider inference and result rebuilding move into sibling modules.
  - `src/handlers/tools.ts`: the tool registry, tool sets and runtime types move into `tool-registry.ts`, `tool-sets.ts` and `tool-types.ts`; the direct-dispatch block moves token-for-token into `direct-dispatch.ts` as `dispatchDirectTool`, pinned by characterization tests.
  - `src/tools/scan-domain.ts`: check dispatch, retry, early results, adaptive weights and types move into `src/tools/scan/`.
  - `src/mcp/execute.ts`: the access log, IP evidence encryption, request telemetry and response builders move into sibling modules.
  - `src/lib/ownership-attribution.ts`: split into `src/lib/ownership/` leaf modules.
- Internal: the brand-audit deps-parity audit now checks the `brand_audit_single` registry entry on its own, so another tool's identical forwarding line can no longer hide a dropped dependency there. Comments that pointed at moved code now name the new files.
- dns-checks stayed at 1.62.2 and the scoring-model stamp remained 1.41.0. The score-bearing SQ-535 Worker policy is versioned accurately in v3.108.3; scoring weights were unchanged.

## [3.108.1] - 2026-11-02

### Fixed

- Resolver consistency uses bounded RFC 8484 wire-format requests for Quad9 and OpenDNS over port 443, with sanitized HTTP, DNS, parsing, transport and deadline diagnostics. The three-responder quorum is unchanged.
- SSL redirects compose caller and cross-host robots deadlines, preserve inconclusive posture and report bounded hop/robots outcomes and timings. Concurrent cancellation cannot turn another caller's robots policy into a fail-open decision or discard a measured cached policy.
- Fetch budget exhaustion uses a named timeout error. CT coverage retains upstream HTTP status, recognized API error codes and bounded response failure phases, including partial pagination stops.

### Added

- A reusable assessment reporting contract distinguishes returned CT samples, stale cache, challenges, unexplained access denials, transport failures and deferred byte-limited reviews, with totals separated by vantage and positive controls. Private runner adoption remains pending.
- Package identity and parity corpus advance together to dns-checks 1.62.2. Scoring model remains 1.41.0; scoring rules and weights are unchanged. Owned CT integration still requires its health, latency, read-credential and service-binding acceptance.

## [3.108.0] - 2026-11-02

### Added

- Optional temporary roaming owner credentials with a required UTC expiry and independent revocation. Only the dedicated credential bypasses the owner IP allowlist; existing static keys and OAuth credentials retain their IP restrictions. Missing, malformed, expired, weak or reused roaming credentials fail closed.
- Private credential provisioning with a seven-day default, guarded secret inventory, stdin-only secret updates, and a mode-0600 recovery record. No scoring change; dns-checks stays at 1.62.1 and scoring model stays at 1.41.0.

## [3.107.1] - 2026-11-01

Axis: dns-checks 1.62.1. `SCORING_MODEL_VERSION` (scoring model) unchanged at 1.41.0.

### Fixed

- web posture `http_redirect` no longer reports a false "Redirect chain not fully assessed" when a redirect hop waited in the section's shared fetch queue (the per-chain 5 s budget started before the wait, so a hop reached its slot already aborted). The section now gives `http_redirect`, `security_txt` and the homepage fetches the section deadline as their budget. An interrupted chain, or a host that was never reached, now names its cause: the time limit ("not assessed within the time limit"), a robots.txt disallow, a URL the outbound-request guard refused, or a network or TLS failure. No scoring change (non-scoring category). Axis: `dns-checks 1.62.1`. (#1339, SQ-489)

## [3.107.0] - 2026-10-31

Axis: dns-checks 1.62.0. `SCORING_MODEL_VERSION` (scoring model) 1.40.0 to 1.41.0.

### Added

- `GET /internal/oauth/ema-self-serve/:tenant_id` returns the record revision as a strong `ETag`; `PUT` accepts it back as `If-Match` (an alternative to the body's `expected_rev`, checked inside the registry transaction). A stale revision answers `409 ema_record_changed` and writes nothing, so a lapse sweep can no longer overwrite a concurrent renewal (#1335, #1336). Malformed, weak, list or wildcard `If-Match` values answer 400.

- Six NON-SCORING categories in `@blackveil/dns-checks`: `web_content`, `csp_quality`, `hsts_preload`, `http_redirect`, `security_txt`, `cert_posture` (`checkWebContent`, `checkCspQuality`, `checkHstsPreload`, `checkHttpRedirect`, `checkSecurityTxt`, `checkCertPosture`: expiry, key strength, CAA vs issuer, DANE TLSA vs logged certificate). They carry weight 0 in the protective tier and are listed in `NON_SCORING_CATEGORIES`; `computeScanScore`, `detectDomainContext` and `computeScanEvidence` drop them, so a non-scoring result is byte-identical to its absence in the score, findings and evidence.
- `fetchPageCapped` (capped GET, manual HTTPS-only redirects, truncated body prefix) and `extractHtmlRefs` (pure string tokenizer) exported from the package root.
- `scan_domain` shows a "Not graded: web posture" section and a structured `webPosture: {nonScoring: true, results}`. Kill switch `WEB_POSTURE_ENABLED` (default on); `cert_posture` reads `BV_CERTSTREAM /cert-meta` only. `batch_scan` and `compare_domains` omit it. Measured: the section on and off scored the same (78/B).

### Changed

- **Scoring change:** the MTA-STS `*.` MX pattern now matches exactly one label (RFC 8461 section 4.1). An MX host that is no longer covered raises the existing HIGH "MTA-STS policy does not cover MX host" finding, so scores can go DOWN for domains whose wildcard only covered multi-label MX hosts. Domains with single-label coverage are unchanged. `SCORING_MODEL_VERSION` is 1.41.0.

## [3.106.0] - 2026-10-30

### Added

- EMA self-serve GET and PUT responses expose the server-managed `rev`. PUT accepts an optional `expected_rev` precondition, checked against the fresh record inside the registry transaction. A stale revision or absent record returns `409 ema_record_changed` without a write. Omitting the precondition preserves existing last-write-wins behavior. Deploy this version before consumers send `expected_rev`.

### Changed

- Update Hono to 4.13.14 and the pinned CodeQL action to v4.39.1.
- Move detailed agent guidance from CLAUDE.md into the repository operations skill.

No new migration, secret, or scoring change. The dns-checks package stays at 1.61.1.

## [3.105.0] - 2026-10-30

Enterprise Managed Auth tenants move to strongly consistent storage, with a self-serve route for the web dashboard and an operator approval step. `@blackveil/dns-checks` stays 1.61.1. Scoring model unchanged. No new secret (`BV_MCP_EMA_ADMIN_KEY` and `BV_MCP_OAUTH_MINT_KEY` were provisioned on 2026-10-29). **One-way data step:** on the first EMA call after deploy, every legacy KV tenant is imported into the registry once; KV copies are kept, read-never, for rollback (see Operator notes).

### Added

- Self-serve EMA tenant route for the web dashboard (`/internal/oauth/ema-self-serve/:tenant_id`, `BV_MCP_OAUTH_MINT_KEY`). A new or re-keyed tenant waits for a one-time operator approval; an issuer shared by more than one customer is refused.
- Operator approve and reject routes (`/internal/oauth/ema-tenants/:tenant_id/approve|reject`, `BV_MCP_EMA_ADMIN_KEY`). Approve compares the reviewed `{issuer, jwks_uri, rev}` with the record, so a change made after review cannot be approved by accident.
- `npm run ema:approve` (`scripts/ema-approve.sh`): prints the exact approve or reject request after checking the issuer, the JWKS host and live key thumbprints. It never sends the request and never reads the admin key.
- The operator tenant list accepts `?cursor=` and returns `next_cursor`.

### Changed

- EMA tenant records and the issuer index live in a dedicated Durable Object instance (`ema-registry`) instead of KV. Every approval, epoch, issuer-ownership and reject decision runs inside one storage transaction, so stale reads can no longer revive a revoked tenant or let two tenants claim one issuer.
- Any revoking change (suspend, delete, reject, re-key, tier change, removing an allowed client id) invalidates that tenant's issued tokens immediately; it used to wait up to about 60 s for KV propagation.
- jwt-bearer grant: the assertion's `nbf` is enforced, a trailing slash on `resource` is tolerated, and the granted `resource` is echoed in the token response.
- The customer guide (`docs/enterprise-managed-auth.md`) covers the dashboard flow.

### Fixed

- `/internal/tools/*`: an empty, short or aliased optional capability key (`BV_MCP_TOOL_DELEGATION_KEY`, `BV_MCP_WATCH_CLEANUP_KEY`) now disables only itself instead of answering 503 to every caller. It still never authenticates.
- `scripts/verify-release.sh` skips or authenticates when the anonymous daily quota is spent.

### Operator notes

- Make no EMA tenant edits while this release deploys or while a rollback is still possible. A rollback restores the KV copies from import time, so a tenant deleted, rejected or disabled after the deploy comes back active and must be re-revoked by hand (runbook §8a).
- Any EMA registry failure answers 503, never 401. A host without a `QUOTA_COORDINATOR` binding answers 503 for every EMA call.
- CI gained a PR-time gate that fails a change to `@blackveil/dns-checks` shipping inputs when the package version still names an existing tag with different contents.

## [3.104.4] - 2026-10-29

Two fixes from a digital-twin adjudication of the 3.104.1 chaos-sweep observations (#1323). Ships the 3.104.2 and 3.104.3 changes too: 3.104.3 reached `main` but was never deployed. `@blackveil/dns-checks` stays 1.61.1. No migration, no new secret, no scoring change.

### Changed

- Scan targets `home.arpa` and `service.arpa` (the local-network names from RFC 8375 and RFC 9665) are now rejected as reserved, like `.home` and `.local`. Other `.arpa` names, including public `in-addr.arpa` reverse zones, are unchanged.

### Fixed

- A session created by `initialize` is now written to the session store before the response is sent, so the client's next request no longer intermittently answers 404 "session expired or terminated" when it lands on a different isolate (seen in production on 2026-10-25). A cold `initialize` may take longer, by up to about 1 s on a cold store write. A failed store write still degrades to the in-memory session and does not fail `initialize`.

## [3.104.3] - 2026-10-29

Release-identity release for 3.104.2. `@blackveil/dns-checks` 1.61.1 (parity corpus 1.61.1) is cut because 3.104.2 changed its WHOIS parser (`packages/dns-checks/src/whois/parse.ts`, the `.eu`/`.be` registrar block) without a package version bump, so the deploy source-identity gate refused v3.104.2 against the `dns-checks-v1.61.0` tag. No code change beyond the version surfaces; behaviour is the 3.104.2 behaviour. Scoring model unchanged. The `bv-whois` and `bv-infra-probe` sidecars were already deployed from v3.104.2 and need no redeploy.

## [3.104.2] - 2026-10-29

Fixes from a live chaos sweep of 3.104.1 (#1320). Takes effect with `npm run deploy:prod`, `npm run deploy:whois` and `npm run deploy:infra-probe`. No migration, no new secret, no scoring change.

### Changed

- `POST /oauth/token` (and the root `/token` alias) now sends `Cache-Control: no-store` on every response, as RFC 6749 section 5.1 asks of a token endpoint. The 415 (wrong content type), 413 (oversize body), 429 and `unsupported_grant_type` responses previously carried no cache header. The 429 from the token rate limiter also now carries `Retry-After` with the seconds left in its window. Bodies and status codes are unchanged.
- The OAuth endpoint rate limiters no longer hold the response for their KV mirror write. With the quota coordinator bound, each limiter call made three serial platform round trips: a KV read that seeds the coordinator, the coordinator call, and a KV write that only mirrors the count. The response does not need the write, and the write cannot change the verdict, so it now runs after the response. That removes one of the three round trips from every `POST /oauth/token` limiter (two per request), the consent limiter on `POST /oauth/authorize`, and the CIMD cache-miss limiter on `/oauth/authorize`. Live timings before the change were about 0.9 to 1.5 s for one limiter call and 1.6 to 3.1 s for two. Limits, windows and fail-closed behaviour are unchanged. The self-host KV-only fallback still waits for its write, because there the write is the count.
- Chaos harnesses (`scripts/chaos/`): `chaos-test-clients.py`, `chaos-test-v210.py` and `score-stability-test.py` accept JSON and Streamable HTTP SSE bodies, expect current behaviour (405 for a GET without `Accept`, 404 for an unknown session, unknown arguments rejected, anonymous batch cap 4), and report quota refusals as skipped rather than failed. The score-stability harness no longer cycles the default domain list to reach `--count`, which had scored one domain twice as two stable results, and records each scan's check statuses and latency. Test tooling only.

### Fixed

- `resources/read` for an unknown URI now answers JSON-RPC `-32002` ("Resource not found: <uri>") and `prompts/get` for an unknown name answers `-32602` ("Invalid prompt name: <name>"), both over HTTP 400 like other invalid-params rejections, instead of HTTP 500 with the generic `-32603`. The handlers throw a typed `JsonRpcClientError` that `executeMcpRequest` maps, rather than matching on the message.
- WHOIS registrar parsing: `.eu` and `.be` registrars now resolve. Those registries print the registrar as a block, a bare `Registrar:` line followed by indented `Organization:` or `Name:` lines, which the shared parser (`@blackveil/dns-checks` whois) refused, so every lookup came back as `unrecognised_response`. The parser now reads that block's value (Organization preferred), stopping at a blank or non-indented line; a block with neither field still yields no registrar, and `.eu` and `.be` are not added to any policy-redaction list. The parser is shared, so this corrects both `rdap_lookup` on the main Worker and the `bv-whois` shim. It takes effect with `npm run deploy:prod` and `npm run deploy:whois` (SQ-446, SQ-451).
- `check_authoritative_dns_infra`: a nonexistent (NXDOMAIN) domain now abstains with "does not resolve (NXDOMAIN), so its authoritative DNS infrastructure was not assessed" instead of the transient "retrying may succeed" wording. It is still an abstention (excluded from scoring, no missing control, no score change); a real no-contact case with a delegation keeps the retry wording.
  The NXDOMAIN detection runs in the infra-probe sidecar, so it takes effect with `npm run deploy:infra-probe` as well as `npm run deploy:prod`.

## [3.104.1] - 2026-10-28

Hardening from the post-merge security review of the Enterprise Managed Auth release (#1318). No new secret; `KV_ENVELOPE_KEY` is now required before a tenant can be seeded.

### Changed

- OAuth `jwt-bearer` (Enterprise Managed Auth): when the tenant's JWKS cannot be fetched (the IdP is unreachable, the stored `jwks_uri` is blocked by the outbound fetch policy, or the response is not a usable key set) the exchange now answers HTTP 503 `temporarily_unavailable` ("Issuer signing keys are unavailable", `Cache-Control: no-store`) and logs one `ema_jwks_unavailable` line with the tenant id and the failure class, instead of a 400 `invalid_grant` that read like a forged assertion. A `kid` still absent after a successful fetch and the one forced refetch stays `invalid_grant`.
- `/oauth/token` rate limiting is cheapest-gate-first again: a known client IP's 600/min per-IP ceiling now covers every grant type and runs before the request body is read, so a flood of max-size bodies is cut without reading them from the 601st request in a minute. After the bounded read, `authorization_code` and every other non-jwt-bearer request still takes the shared 30/min per-IP bucket (429 from the 31st), and a jwt-bearer exchange takes only its (IP, issuer) 120/min bucket and never the shared one. Cost per request from a known IP: `authorization_code` and other non-jwt-bearer grants now consume two limiter operations (ceiling + shared bucket) instead of one; jwt-bearer stays at two (ceiling + issuer bucket). An unknown IP (no `cf-connecting-ip`) is unchanged: no ceiling, the shared bucket for every grant. The ceiling's counters move to a new key (`oauth:token-ceiling-rl:`), so they restart once at deploy.
- Internal: one shared `sha256Hex` (`src/oauth/jwks.ts`) backs the CIMD cache, the EMA issuer index and the OAuth coordination keys, and every key hashes byte-identically (pinned by fixed-input tests). The EMA tenant schema's default `allowed_client_ids` reuses `CLAUDE_WEB_CIMD_CLIENT_ID`. `isPlainObject` and `decodeJsonSegment` are exported from `jwks.ts` for the token endpoint to reuse.
- Enterprise Managed Auth operator route: `PUT /internal/oauth/ema-tenants` now answers `409 envelope_key_required` and writes nothing while `ENABLE_OAUTH` is `true` and `KV_ENVELOPE_KEY` is unset or unparseable. Tenant records are read fail-closed (a plaintext record reads as absent once the key is set), so a tenant seeded without the key would have vanished, with its tokens answering 401, the moment the key was added. Set `KV_ENVELOPE_KEY` and redeploy before seeding the first tenant (runbook section 8a). An upsert also now reads the tenant record once instead of up to three times, so the token-epoch decision and the old-issuer release come from the same snapshot; epoch rules, `issuer_conflict` and orphaned-index release are unchanged. No migration, no new secret.

### Security

- OAuth `jwt-bearer`: the assertion's `iss` and `client_id` are now also checked on the signature-verified payload (the normalized `iss` must equal the routed tenant's issuer and `client_id` the request's), rejecting a mismatch with `invalid_grant` "Assertion not accepted". Before, only the unverified decode that picks the tenant read them; the signature covers the same bytes, so this is defence in depth rather than a reachable bypass.

### Fixed

- OAuth (CIMD): a client metadata document that lists a redirect URI outside the allowlist no longer fails as a whole. The cached client record keeps only the allowlisted redirect URIs, so a non-allowlisted redirect still never matches; a document left with no allowlisted redirect URI is still rejected and negatively cached for 60 s. Before, one unexpected entry in Claude's published document would have answered "Unknown client_id" to every Claude user. Only the number of dropped entries is logged.
- EMA (JWKS): an ID-JAG whose JWS header has no `kid` now verifies against a key set that publishes several compatible keys, as during key rotation. Up to five candidates are tried in set order and the first that verifies is accepted; more than five, or any candidate with private material or a weak or unimportable key, is refused as `no_key`. A header `kid` still selects exactly one key.

## [3.104.0] - 2026-10-28

### Added

- **Enterprise Managed Auth (EMA)** for Claude Team and Enterprise organizations (US-14, #1316). `POST /oauth/token` accepts the RFC 7523 `jwt-bearer` grant with an Identity Assertion JWT Authorization Grant (`typ: oauth-id-jag+jwt`, RS256/ES256) signed by a customer IdP that an operator has registered as a tenant. The assertion's issuer must be an enabled tenant whose entitlement has not lapsed, the requesting `client_id` must be on that tenant's allowlist and resolve, the assertion's `client_id` claim must match it, the signature must verify against the tenant's JWKS (one forced refetch on an unknown `kid`), `aud` must be this server's issuer, the lifetime at most one hour within 30 s of skew, a `resource` must name `/mcp`, and each `jti` is accepted once. The response grants scope `mcp` at the tenant's tier (never owner), clamped to the entitlement, with no `refresh_token`. Authorization-server metadata lists the grant and advertises `authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:id-jag"]`.
- OAuth **Client ID Metadata Document (CIMD) clients**: `/oauth/authorize`, the jwt-bearer grant and `/internal/oauth/grants` accept an https `client_id` URL such as Claude's without Dynamic Client Registration. The document is fetched through `safeFetch` with no redirects, a 3 s timeout and a 5 KB cap; it must name itself as that exact `client_id`, describe a public client and list only allowlisted redirect URIs. Valid documents are cached for an hour (sealed when `KV_ENVELOPE_KEY` is set). Loopback redirects (`localhost`, `127.0.0.1`) match with the port ignored (RFC 8252 section 7.3) for CIMD and DCR clients alike. Metadata advertises `client_id_metadata_document_supported: true`; OAuth `client_id` inputs accept up to 512 characters (was 200).
- **EMA tenant store and operator route**: `PUT/GET /internal/oauth/ema-tenants` and `GET/DELETE /internal/oauth/ema-tenants/:tenant_id` register the IdP issuers a tenant trusts (issuer normalized, one issuer per tenant, `jwks_uri` resolved from the issuer's OIDC discovery document when omitted and validated as a public outbound URL), gated by the existing `BV_MCP_OAUTH_MINT_KEY`; records are sealed in `SESSION_STORE` when `KV_ENVELOPE_KEY` is set and treated as absent when unsealed or mismatched. No migration, no new secret.
- `src/oauth/jwks.ts`: an RS256/ES256 JWS verifier with a cached, bounded JWKS fetch (600 s cache, 5 s timeout, 64 KB cap, no redirects, single-flight forced refresh at most once per 60 s per URI, key-less sets rejected, `key_ops` honoured, cached set returned when a forced refresh fails).
- Documentation and tooling: `docs/enterprise-managed-auth.md` (customer-administrator setup guide, Okta values, troubleshooting by error code), an operator runbook section on seeding, suspending and verifying a tenant, and `scripts/verify-ema.sh` (`npm run check:ema`) for live post-deploy verification of the metadata, the 401 challenge and the grant.
- `bv-ct-index` sidecar: name lookups skip runs that cannot hold the domain. Each run carries a per-run key filter (a Bloom filter over name prefixes) checked inside the D1 catalog query, and the catalog finds overlapping runs through a new interval index. Migration `0005_runs_key_filter.sql` adds two nullable columns and must be applied to the remote D1 before this code deploys; runs written before it have no filter and are always read until compaction rewrites them. The sidecar is still not bound to bv-mcp.
- `bv-ct-index` sidecar: `npm -w packages/bv-ct-index run test:coverage` writes a real coverage report (Istanbul provider) and a tracked `.claude/quality-gate/crap.json` lets the CRAP gate measure the package. Test-tooling only.

### Changed

- An unauthenticated `tools/call` to a paid-only tool now returns HTTP 401 with `WWW-Authenticate: Bearer error="invalid_token", error_description="Authentication required for this tool", resource_metadata="<issuer>/.well-known/oauth-protected-resource", scope="mcp"` instead of a bare 403, when OAuth is enabled and ready, so clients that start OAuth on a 401 (Claude's Connect card, Enterprise Managed Auth's silent exchange) can reach paid tools. The JSON-RPC body (`-32003` + `data.upgrade`) is unchanged; signed-in free/agent callers still get a plain 403, batch requests stay HTTP 200, and self-hosts without OAuth keep the 403. A rejected bearer on `/mcp` also carries the `invalid_token` challenge when OAuth is ready, and `WWW-Authenticate` is exposed through CORS.
- OAuth `jwt-bearer` rate limiting: these exchanges no longer share the 30/min per-IP `/oauth/token` bucket, because every claude.ai exchange for every tenant arrives from Anthropic's small egress range. A request from a known client IP is limited per (IP, claimed issuer) at 120/min with a 600/min per-IP ceiling across issuers; an unknown IP keeps the shared bucket. Every other grant, including malformed or oversize bodies, is still gated by the shared bucket first.
- OAuth `jwt-bearer` rejections of an unknown, disabled or lapsed tenant all return `invalid_grant` with the single description `Assertion not accepted`, so the error text cannot enumerate which issuers are trusted.
- `/internal/oauth/grants` (bv-web paid consent) resolves CIMD clients, matches loopback redirects with the port ignored, requires the requested `redirect_uri` to pass the same redirect policy as `/oauth/authorize` (400 `invalid_redirect_uri`), and accepts a `clientId` up to 512 characters. The `authorization_code` exchange is unchanged.
- `bv-ct-index` sidecar: a lookup opens only the runs that hold its page (lazy merge driven by the block index), so a 50-name page of a very large apex no longer reads every overlapping run. Compaction runs every 15 minutes (cron `2,17,32,47 * * * *`), compacts tier 0 in 15-minute windows, rolls tier-1 runs up hourly, and writes output runs up to six at a time; a new `ct_compaction_job_done` log line reports each job. No migration; takes effect with `npm run deploy:ct-index`.

### Security

- EMA **tenant-wide revocation**: disabling, deleting or re-creating a tenant, letting its `entitlement_expires_at` pass, or changing its tier cuts off that tenant's existing access tokens within KV propagation (about 60 s) instead of at expiry. Every EMA token carries a `tep` claim (the tenant's server-managed `token_epoch`, set on create and on each suspend), and each `/mcp` request with an `ema:` subject re-reads the sealed tenant record; a mismatch gets the normal 401 challenge and a store outage the retryable 503. Re-enabling a tenant does not revive earlier tokens. Non-EMA bearers do no extra I/O.
- OAuth CIMD hardening: a `client_id` with an explicit port is not CIMD-shaped (closes a port oracle), cache-miss metadata fetches are limited to 10 per client IP per 60 s on `/oauth/authorize`, a failed fetch is negatively cached for 60 s, `getClient` no longer builds a KV key for a `client_id` over 200 characters (a 512-character id previously answered 503), and CIMD cache records live at `oauth:cimd:<sha256>` outside the keyspace `getClient` reads.
- EMA tenant store: with `KV_ENVELOPE_KEY` set, an unsealed tenant record or one whose `tenant_id` does not match its key is treated as absent; `normalizeIssuer` is idempotent; a `jwks_uri` must pass the outbound-URL gate before it is stored; an issuer index entry whose owning record is missing no longer blocks re-registration or deletion.

### Fixed

- `bv-ct-index` sidecar: a compaction output put that fails now fails the job before its catalog swap, so a rejected parallel put can no longer leave the catalog pointing at an R2 object that was never written. A scheduled event whose cron matches no case logs `ct_cron_unmatched` instead of doing nothing. No migration; takes effect with `npm run deploy:ct-index`.

## [3.103.3] - 2026-10-26

### Fixed

- Preserve fresh cache fallbacks after KV recovery and overlapping writes; deduplicate concurrent misses before sentinel I/O and retain newer in-flight computations during cleanup.
- Stop SSE timers immediately on cancellation and close streams safely after formatter failures.
- Abort timed-out tenant webhooks and dispose response bodies without delaying delivery status.
- Reject failed compiler runs that emit no parseable diagnostics.

### Changed

- Clear all 528 existing test type errors and tighten the hermetic test typecheck baseline to zero.
- Advance `@blackveil/dns-checks` package and parity corpus to 1.61.0. Sparse score types match measured-only results; undefined scores remain unmeasured. Scoring weights, thresholds and numeric formulas are unchanged.

## [3.103.2] - 2026-10-26

### Fixed

- Ownership wording in shadow-domain and lookalike reports now states when common ownership was not established, rather than claiming a different registrant from nameserver differences alone. Lookalike advice requires ownership confirmation before blocking mail or requesting takedown, while preserving the compact response budget. Ownership verdicts, signals, severity and scoring are unchanged (#1306; partially addresses #1291).

## [3.103.1] - 2026-10-25

### Fixed

- bv-ct-index: compaction cleanup no longer scans the whole runs catalog to check whether an R2 object is still referenced. Migration `0004_runs_r2_key.sql` adds an index on `runs.r2_key`; cleanup selection and the R2 deletion policy are unchanged (#1303). The migration is applied to the remote D1 database separately, before the sidecar deploy.

### Changed

- Release tooling: `.claude/skills/bv-mcp-release/scripts/verify-release.sh <X.Y.Z>` replaces the hand-written post-deploy probe (#1304).

## [3.103.0] - 2026-10-25

### Changed

- **Every tool rejects unknown arguments.** All tool argument schemas are now strict, including the nested `compare_baseline` `baseline` object. A call that carries an undeclared key fails with `Invalid request: unknown argument(s): <keys>` (nested keys are path-qualified, e.g. `baseline.foo`). Before, the key was silently accepted and ignored on 76 of the 86 tools. Every tool's `inputSchema` now publishes `additionalProperties: false` to match. `format` is now declared on `discover_brand_domains_status`, `discover_brand_domains_findings`, `brand_audit_status`, `brand_audit_get_report`, the three brand-audit watch tools and the four M365 tools, so it is still accepted there. A `force_refresh` sent to a tool that does not declare it is rejected without using up a free-tier force-refresh quota unit. The internal door strips its own legacy-watch proof keys before dispatch, and `/internal/tools/batch` forwards an allowlisted argument only to tools that declare it. The tool count is unchanged.
- **Tool annotations tell the truth.** `openWorldHint` is now per-tool (default `true`) and `false` for the 15 tools that read only our own D1/KV/DO state, bundled data or the stored state of a job already started (`explain_finding`, `get_benchmark`, `get_provider_insights`, `get_domain_rank`, `batch_scan_status`, `batch_scan_findings`, `brand_audit_status`, `brand_audit_get_report`, `discover_brand_domains_status`, `discover_brand_domains_findings`, `list_brand_audit_watches`, `delete_brand_audit_watch`, `scan_buckets_status`, `scan_buckets_findings`, `osint_investigation_status`). `batch_scan_start` now advertises `idempotentHint: true`; `brand_audit_single` advertises `readOnlyHint: false` and `idempotentHint: false` because each uncached call charges a monthly quota unit, which also puts it in the request-dedup window and moves its WASM permission mode from `ReadOnly` to `WorkspaceWrite`. The 15 previously undescribed input properties (`query`, `investigationId`, the `scan_buckets_*` args and the `batch_scan_status`/`batch_scan_findings` `format`) now carry descriptions, and an audit pins all of the above.

### Fixed

- **`blackveil check` sends only the arguments the tool declares (#1301).** With every tool now rejecting undeclared arguments, `blackveil check root_server_set <domain>` was rejected because that tool takes no domain. The CLI now reads each tool's published `inputSchema`.

## [3.102.0] - 2026-10-25

### Changed

- **Rejected requests are tool errors, not scored findings (#1299).** When `brand_audit_batch_start`, `brand_audit_status`, `brand_audit_get_report`, `discover_brand_domains_start`, `discover_brand_domains_findings`, `register_brand_audit_watch`, `delete_brand_audit_watch` or `brand_audit_single` rejects or fails a request, the result is now `isError: true` with `structuredContent {kind, message, ...extras}`. Previously it was a passing, scored HIGH finding about the domain. The kinds are `invalidInput`, `notFound`, `quotaExceeded`, `batchTooLarge`, `watchLimitExceeded`, `persistenceFailure`, `enqueueFailure` and `readFailure`. Success output is unchanged.
- **Six tools no longer publish an `outputSchema` (#1299).** These are `brand_audit_batch_start`, `brand_audit_status`, `brand_audit_get_report`, `register_brand_audit_watch`, `delete_brand_audit_watch` and `brand_audit_single`. The `discover_brand_domains_*` tools already published none. Their error `structuredContent` has no `score` or `passed`, and MCP clients validate `structuredContent` against `outputSchema` even when `isError` is set. The tool count is unchanged.
- **A bv-recon watchlist refusal is an access refusal (#1299).** The five `osint_investigate_*_start` tools and `scan_buckets_start` now return `isError` carrying the `targetNotAuthorized` marker, never the retryable `checkStatus: 'error'`.

### Fixed

- **Recon input validation (#1299).** The OSINT start tools and `scan_buckets_start` reject IP literals, `localhost`, CRLF, NUL, script and SQL text, path traversal and URLs at the MCP boundary, before any call to bv-recon.
- **Refusals are never cached (#1299).** Cache keys are not principal-scoped, so a quota or tier refusal for one caller used to be served to every caller for the same arguments until the TTL expired.
- **Session tombstone outage is logged (#1297).** The KV tombstone probe still fails open, but it now logs when the read throws.

### Dependencies

- undici 7.30.1 and zod 4.6.7 across the dev toolchain (#1298). This clears all `npm audit` findings (5 high, all dev scope).

## [3.101.2] - 2026-10-25

### Changed

- Dependencies: Cloudflare toolchain. Root `wrangler` 4.151.3; sidecar `wrangler` 4.152.0; `@cloudflare/vitest-plugin` 1.4.7; `@cloudflare/workers-types` 5.20261024.1; `miniflare` 5.20261019.2-beta; `esbuild` 0.28.2. Each sidecar keeps its nested `wrangler` install, which supersedes dependabot #1286 (#1292).
- Dependencies: `eslint` 10.13.0 and `typescript-eslint` 8.72.0 (#1292). `tsup` 9.0.0 and `tldts` 7.4.19 (#1295).
- Dependencies: `cf` 1.0.0-beta.21 in all four config packages. Before the bump, `cf build` output was re-measured and is byte-identical to beta.14. `cf` now installs per package, so the package-local `cf` binary that `scripts/deploy-private.mjs` calls exists again (#1293).
- No scoring, detection or tool-surface change.

## [3.101.1] - 2026-10-23

### Changed

- Dependencies: `@typesafe-ai/sdk` 0.6.0 → 0.7.0 (#1287); codeql-action pins bumped (#1288). No scoring, detection or tool-surface change.

## [3.101.0] - 2026-10-23

### Added

- bv-ct-index: the tailer fans out across logs and windows its reads so it keeps up with CT publication (it had been reading about 10% of new entries; #1278); per-caller read keys and the tailer backlog on every answer, step 0 of serving callers other than this Worker (#1279); certificate details (key type and size, signature algorithm, serial, SAN count) stored from every precert and returned by `/cert-meta`, off until `CERT_DETAILS=on` (#1280).

### Changed

- Worker: bv-ct-index requests now name the caller (`X-BV-Caller: bv-mcp`) and carry the read-key bearer when one is configured; without it the index answers 401 and the lookup falls through to public sources (#1279).
- Release tooling: the root `prepack` now fails when the embedded version in `dist/index.js` or `dist/stdio.js` differs from the release version, so a stale build cannot ship (#1282).
- CI: the repo-wide BUSL positioning sweep now runs inside the required File hygiene check, so a docs-only PR can no longer add an offender unseen (#1283); Dependabot ignores `cf` because the sidecar pin is audit-enforced (#1285); codeql-action pins bumped (#1277).
- The root package's `@blackveil/dns-checks` dependency range is raised from `^1.0.4` to `^1.60.2`, the version this Worker and the `blackveil-dns` CLI/stdio bundle are built and tested against (`dist` imports the `.`, `./scoring` and `./whois` entry points). The old floor let an install of `blackveil-dns` resolve any 1.x release.

### Release notes

- npm publish cycle prepared (operator-run; nothing is published by the repository). The npm registry still serves `blackveil-dns` 2.13.0 (2026-05-30) and `@blackveil/dns-checks` 1.3.12. The publish brings them to `blackveil-dns` v3.100.1 (81 public tools, 36 `check_*` tools, from `npm run check:tool-surface`) and `@blackveil/dns-checks` 1.60.2 (tag `dns-checks-v1.60.2`, source unchanged since). Publish `@blackveil/dns-checks` first: the `blackveil-dns` bundle imports it as an external dependency. The scoring library that bv-web-prod vendors is a tarball pinned by version (`vendor/blackveil-dns-checks-1.60.1.tgz`), so publishing 1.60.2 to npm does not change what bv-web-prod consumes.
- Correction to the entry above: npm publishing stays closed (#719; unlock needs a named external requester and OIDC trusted publishing, never a local token), and if it is unlocked the `blackveil-dns` publish is a NEW patch version (v3.100.2) cut at a commit that carries the `^1.60.2` floor, not the existing `v3.100.1` tag, which still pins `^1.0.4`. The root `prepack` gate now also fails when the built `dist/index.js` or `dist/stdio.js` embeds a version other than the release version. See `.claude/skills/bv-mcp-release/SKILL.md`.
- The `@blackveil/dns-checks` description says "16 checks" but the package exports 17 check functions (measured with `grep -c '^export { check' packages/dns-checks/src/checks/index.ts`, which prints 17 and matches the 17 rows of the Available Checks table in `packages/dns-checks/README.md`). Correct the description in the next dns-checks version; 1.60.2 is left as published because editing it would change the tag's identity.

## [3.100.1] - 2026-10-20

Patch release: one wording fix in the OSINT report (#1270). `@blackveil/dns-checks` 1.60.2 and scoring model 1.40.0 are unchanged.

### Fixed

- The `osint_investigation_report` detail sentence now says "at least N name(s)" for a floor-basis CT count. It printed "=N" in v3.100.0 because the output sanitiser replaces `>` with a space.

## [3.100.0] - 2026-10-20

Feature release: a `deep_infrastructure` OSINT report now composes this Worker's own CT discovery (#1268). `@blackveil/dns-checks` 1.60.2 and scoring model 1.40.0 are unchanged.

### Added

- `osint_investigation_report` composes `discover_subdomains` for a `deep_infrastructure` investigation: the report carries a `ctDiscovery` summary (count basis, coverage line, cache state, and the names the recon sample did not already list). The target is remembered at start time in the owner KV, because the recon service's status route deliberately omits the query. The quota-aware CT ladder stays in this Worker; the recon service's own CT leg is a plain crt.sh sample.

## [3.99.1] - 2026-10-19

Maintainability release: brings the tiered CRAP-gate offenders under the gate ceiling (US-13, #1264 #1265), plus two small fixes and dependency bumps. Every target keeps its name, signature and output, and output-pinning specs guard the splits. `@blackveil/dns-checks` 1.60.2 (parity corpus 1.60.2) is cut because its check sources were refactored (DNSSEC, SVCB/HTTPS, DANE analysis, key strength); behaviour is unchanged and pinned by snapshot specs. Scoring model 1.40.0 (unchanged).

### Fixed

- The AWS Route 53 `add_txt` provider guide now shows the real record name in its "set the record name" step. It previously printed a literal `${params.name ?? '@'}`.

### Changed

- Complexity-reduction refactors with no behaviour change across auth/session/origin gates, quota validation and Durable Object routing, MCP dispatch and access logging, the CLI, brand-audit entry points and cron handlers, the scheduler rate logic, tenant-discovery parsers, tool-output formatters, recon/probe tools, record parsers and the SMTP STARTTLS line parser. 48 previously untested bodies gain tests. The quota-routing refactor keeps exact Durable Object routing for a sharded kind whose shard field is `null`.
- Dependencies: zod 4.6.7, marked 18.1.x, drizzle-orm 0.45.4, tldts 7.4.18, eslint 10.12.0, typescript-eslint 8.71.2, @types/node 26.6.5, actions/setup-node 7.1.0 (#1266).
- `scripts/test-client-matrix.mjs` exercises every tool with valid arguments (#1262).

## [3.99.0] - 2026-10-18

### Changed

- `discover_subdomains` and the SAN correlator report the owned CT index (`bv-ct-index`, answering behind the `certstream` binding) honestly. A response carrying `coverage.source === 'bv-ct-index'` maps the `certstream` source to the new `historyWindow: 'forward-from'`, with `indexStartedAt` and `freshThrough` on the per-source coverage record and in the caveat ("owned CT index, names observed since <date>"). A legacy upstream with no `coverage` keeps `historyWindow: 'unknown'`. Discover tools are unscored: scoring model 1.40.0 (unchanged), no `@blackveil/dns-checks` change.
- A young (under 200 days since `indexStartedAt`) or truncated owned-index answer now counts as contributing but NOT exhaustive: crt.sh and CertSpotter are still consulted within the existing 24 s budget, the names are merged, and both sources appear in `coverage.perSource`. Previously any non-null `certstream` answer, even one with zero names or zero siblings, ended the ladder. A mature (200 days or older), untruncated answer keeps the short-circuit, and `countBasis` / `indexExhausted` are unchanged for every other source. A 503 from the index remains a source failure that falls through to crt.sh, never a zero result.
- A partial owned-index answer can no longer suppress the fallbacks through the cache. An index-only floor (crt.sh and CertSpotter both down) is not written as a fresh answer, so the next call asks crt.sh again instead of being served the floor for up to an hour. When the 24 s budget is already spent, the index names are unioned with the 7-day last-known-good cache and the result is flagged `partial`. If `/enumerate` faults on a bv-ct-index answer, `/sans` is no longer accepted as an enumeration (it lists other-apex co-listings, so it produced a confident zero); the source is recorded as failed and the ladder falls through to crt.sh. Index-only names now carry the `firstSeen`, `notAfter` and `issuer` from `/enumerate` `entries[]`, so the display sort, the 500-name cap, expiry and the shadow-subdomain check treat them like any other name. In the SAN correlator a young owned index with no direct source answering now returns `queryStatus: 'partial'`, not `ok`.
- Owned-index completeness is stricter. `indexStartedAt` and `freshThrough` must be ISO-8601 instants with a zone; a bare `"1"`, `"2026"` or a date-only string is invalid (it used to parse as a distant-past date and read as a MATURE index that short-circuited the fallbacks) and is treated as partial. A mature index must also be fresh: a missing, invalid or more than 6 h old `freshThrough` (`OWNED_INDEX_MAX_STALENESS_MS`) is partial, so a stalled or kill-switched tailer cannot keep claiming completeness. When crt.sh and CertSpotter are both down with a live budget, the index names are now unioned with the last-known-good cache and flagged `partial` (previously only when the budget was spent). A crt.sh `[]` while CertSpotter fails or is skipped no longer writes the index-only floor to the fresh cache.

## [3.98.3] - 2026-10-11

### Fixed

- Legacy SSE requests reject unavailable streams before dispatch and return completed responses if delivery fails after dispatch.
- Tool result citations use the public scanner URL for domains outside the published report corpus (#1228).
- Development dependencies resolve sharp 0.35.5 and patched Miniflare while preserving the nested Wrangler installs required by CF deployment tooling.

## [3.98.2] - 2026-10-09

Public-surface copy fix plus a docs-only package patch. v3.98.2 ships the self-serve upgrade URL change (#1234), the npm-state and commercial-licence docs (#1235) and `@blackveil/dns-checks` 1.60.1 (README-only, parity corpus 1.60.1; #1236). Scoring model 1.40.0 (unchanged). The release commit carries BOTH `v3.98.2` and `dns-checks-v1.60.1`; the two-tag case is handled by `selectReleaseTag` (#1224).

### Changed

- `@blackveil/dns-checks` 1.60.1 (parity corpus 1.60.1), README-only: the package README now links the commercial-licence contact (#1235). No code, scoring or schema change; scoring model 1.40.0 unchanged. Cut because `packages/dns-checks/README.md` ships inside the package, so the deploy source-identity gate (#1213) requires a fresh `dns-checks-v1.60.1` tag once the 1.60.0 inputs changed.
- The `self_serve` upgrade envelope on paid-only 403s and volume 429s now points at `https://blackveilsecurity.com/contact?service=mcp-enterprise` instead of `/pricing`. No self-serve plan grants a bv-mcp tier, so `/pricing` sent buyers to a Pro plan that does not unlock the refused tool; the contact form is what the site itself links for these tools. `channel`, `tier_required` and wording are unchanged; `UPGRADE_URL` (unused) is removed. Revert to `/pricing` only once the Developer tier is sold self-serve with the contract-flag gate on (twin ruling SQ-329).

## [3.98.1] - 2026-10-05

Release-gate fix. v3.98.0 was tagged but never deployed: its own `check:release-integrity` blocked the pinned deploy. v3.98.1 ships everything listed under 3.98.0 plus this fix. dns-checks 1.60.0 (unchanged; `dns-checks-v1.60.0` stays on the 3.98.0 commit); scoring model 1.40.0 (unchanged).

### Fixed

- `check:release-integrity` read HEAD's tag with `git describe --tags --exact-match`, which returns only one tag; on a release commit that also carries the `dns-checks-v<version>` tag required by #1213 it returned the dns-checks tag and blocked a correctly pinned `deploy:prod`. It now reads every tag via `git tag --points-at HEAD` and selects the single `vX.Y.Z` tag (`selectReleaseTag`); no release tag or two release tags still block (#1224).

## [3.98.0] - 2026-10-05

Fail-open follow-up wave (#900) plus discovery provenance and release-identity hardening. Package change in `@blackveil/dns-checks` 1.60.0 (parity corpus 1.60.0); scoring model 1.40.0 (unchanged). A `dns-checks-v1.60.0` tag on the release commit is required by the deploy source-identity gate (#1213); bv-web-prod re-vendor of dns-checks 1.60.0 required to reach the published security reports.

### Added

- Unmeasured results expose `verdictWithheld: true` in the public result type and MCP output schema (#1193, #1220). Existing status, score, passed and cache markers remain unchanged; false or absence does not establish measurement. dns-checks 1.60.0 / parity corpus 1.60.0 carry the additive contract; scoring model unchanged. Recon target authorization remains an operator action.
- Brand discovery: MX overlap isolates the per-customer tenant id for Proofpoint (`pphosted.com`) and Forcepoint (`mailcontrol.com`) instead of a host-minus-suffix prefix; a shared isolated tenant id is recorded as `evidence.sharedTenant`, a shared platform alone is not ownership-bearing (#1221). Also fixes the same-tenant check comparing a candidate against only the first seed host on a suffix.
- SAN discovery retains bounded per-observation certificate provenance (Certspotter `tbs_sha256`, full DNS names, candidate mappings; at most 64 observations / 32 mappings with truncation markers) and reports observed SAN issuance comparisons (#1214, refs #1188). Candidate lists, confidence and ownership verdicts are unchanged.
- `check_lookalikes` findings report the measured candidate MX ownership predicate and descriptive seed MX placement (#1216, refs #1192). No verdict, ranking, confidence or score change.

### Fixed

- Abstention on unmeasured DNS (#1208, #900): `check_fast_flux`, `check_rbl`, `check_nsec_walkability`, `check_srv`, `check_mx_reputation`, `check_agent_discovery` and `check_txt_hygiene` no longer return score 85–100 / `passed: true` when every probe rejected; they return the DNS-error abstention (score 0, `passed: false`, `checkStatus: 'error'`, `partial: true`). Genuine NODATA remains a measurement. Record parsing: DKIM grades keyless `p=` records and no longer reads base64 padding as `k=`; BIMI tags parse as delimited fields; TLS-RPT `rua=` shares the MTA-STS parser. Cache keys: `check_fast_flux` now includes `rounds` and `discover_brand_domains` includes `dkim_selectors`.
- `check_dnssec_chain`: an unobserved chain (DS and DNSKEY probes both failed) abstains instead of being diagnosed as broken, and the walk stops after two consecutive both-failed zones (#1209, #900). `check_lookalikes` / `check_shadow_domains` abstain when no candidate lookup measured anything; the re-probe's own `authProbeFailed` is counted so a measured full-timeout re-probe is not over-abstained.
- Score impact (#1208, #1209): only failure paths move — a scan-included check whose probes all failed is now excluded from the scan score (renormalised) rather than credited; measured results are unchanged.
- Brand audit async path carries `certspotterToken` through queue dispatch → pipeline → `discoverBrandDomains`, so SAN failover is not bound by the unauthenticated quota (#1189, #1195).
- `check_subdomailing` discloses unassessed SPF macro-template targets alongside measured risks without changing score (#1205); lookalike attribution ranking receives the parked web reading and refused-probe prose is corrected (#1206); operator alerts send recovery notifications and reset incident cooldowns (#1164) (#1211).
- CT-source guidance reports the configured source budget (8 s crt.sh/certstream, 22 s public-suffix crt.sh, 14 s Certspotter) and no longer infers a provider failure cause or quota exhaustion from HTTP 429 (#1212, refs #1147).
- Certstream certificate-metadata adapter validates the issuer response at runtime; a malformed issuer can no longer produce a false CDN certificate signal (#1215, refs #1147).
- Dependencies: root `undici` override to ≥ 7.29.1 resolves six Dependabot alerts (#1210).

### Changed

- Release integrity: deploy mode checks dns-checks source/build inputs against the exact `dns-checks-v<version>` tag and fails closed on a missing tag, manifest mismatch or changed shipping inputs; app deploy overrides cannot waive it (#1213).
- `dns-checks-release.yml` publishes the immutable artifact and records a manual-promotion handoff (version, tag, SHA-256, tagged checkout commit) instead of attempting a credential-less consumer dispatch (#1217, refs #1187).
- Repo-safety scanner `real-email` rule ignores semver ranges in URL paths (dependabot compare URLs) (#1195).
- Schema-fence audit skips gitignored local-notes docs (#1222).

### Documentation

- Release identity clarification (#1187, #1218): the published `dns-checks-v1.59.0` artifact identifies tagged source `7518cfb4`; it does not include later package changes. Promoting newer package source requires a newly versioned immutable artifact. The earlier dns-checks 1.58.0 re-vendor instruction below records historical triage, not a current release command.
- Ownership Ruling A explains why a stricter candidate DMARC policy and a SAN containing seed and candidate names do not establish organizational ownership (#1219).

## [3.97.0] - 2026-10-04

Fail-open scanner wave (Sidequest SQ-307..312; issues #1196–#1202, landed as #1203 and #1204): seven places where an unmeasured probe, a stub answer or an unexpandable record was reported as a verdict. Each fix was reproduced by a failing test before the code changed. Package change in `@blackveil/dns-checks` 1.59.0 (parity corpus 1.59.0); scoring model 1.40.0.

### Fixed

- `check_dbl`: a blocklist zone that answers with a rate-limit or access stub (Spamhaus `127.255.255.x`, URIBL `0x01`) or an unrecognised return code is no longer counted as a "not listed" verdict (#1197, #900). The unqualified "Domain not listed on any blocklist" is emitted only when every zone returned a usable verdict; otherwise the claim is bounded to the zones that did ("No listings on the zones that answered", `low`, with `zonesChecked` / `unansweredZones` / `quotaLimited` / `unrecognizedResponses`). Zero answered zones, or zero usable verdicts across answered zones, now abstain (`checkStatus: 'error'`, score 0, `passed: false`, `partial: true`) instead of pinning a fabricated clean reputation in the 3600 s cache. Spamhaus `127.255.255.252/.254/.255` are decoded separately (`stubKind: 'typo' | 'public_resolver' | 'excessive_queries'`); `.254` is the registry refusing queries from public resolvers, which is persistent from a DoH vantage, and the finding says so. Score impact: `dbl` is intelligence-only (not in the scan score); direct callers see `low` instead of `info` for a URIBL stub and an abstention instead of a pass when no zone gave a verdict.
- `brand_audit_single`: when the synchronous budget expires and the call hands off to `brand_audit_batch_start`, the result abstains (`checkStatus: 'timeout'`, score 0, `passed: false`, `partial: true`) instead of returning `passed: true` / score 100 over a single `info` finding (#1196). The handoff finding keeps `asyncHandoff`, `timedOut`, `target`, `recommendedTool` and `deadlineMs`, and adds `inconclusive: true`, `errorKind: 'timeout'`, `notAssessed: 'sync_budget_exhausted'`; it never carries `missingControl`. The quota deferral is unchanged. `'timeout'` rather than `'error'` so `scan_domain`'s transient-zero retry never re-runs an audit that was already handed off. Score impact: none on `scan_domain` (brand audit is not a scan category).
- `check_resolver_consistency`: a unanimous answer is called `CONSISTENT` only when at least `CONSISTENCY_QUORUM` (3) of the 4 configured resolvers responded (#1199). Below quorum the record type is `INCOMPLETE` (`low`) naming the count and the unreachable resolvers; divergent answers from 2+ responders (`SPLIT_HORIZON` / `SUSPICIOUS`) are unchanged. Every finding carries fan-out coverage (`resolversQueried`, `respondedCount`, `unreachableResolvers`, `quorum`, `quorumMet`), the overall-timeout path names late resolvers instead of `unknown`, the full format prints `answered N/M`, and a result with any below-quorum type is `partial` so a degraded fan-out is not cached for the TTL. Score impact: `resolver_consistency` is intelligence-only; direct callers that saw `CONSISTENT` / 100 from 2-of-4 agreeing resolvers now see `INCOMPLETE` (`low`). Measured 2026-10-04 (local curl, one signal): `doh.opendns.com/dns-query` answers HTTP 400 to the JSON dialect and `dns.quad9.net:5053` timed out; if the Worker sees the same, 2-of-4 is the steady state and real runs will mostly read `INCOMPLETE` + `partial` until the resolver list is revisited (operator decision, not changed here).
- `check_subdomailing`: an SPF `include:` / `redirect=` target that contains an RFC 7208 §7 macro (`%{…}`, `%%`, `%_`, `%-`) is a template only a receiving MTA can expand, not a hostname. It is no longer probed as a literal name, no longer scored `void_include` and no longer spends a TXT lookup in the include walk (#1200, #1103). The probe returns a not-assessable result (`unmeasured: true`, `macroTemplate: true`), the walk treats it as a childless leaf that still consumes one `MAX_INCLUDE_PROBES` slot (DFS cap semantics unchanged), the summary discloses `N macro-template include(s) not probed` with `macroTemplateCount` kept separate from `unmeasuredCount`, and when every include is a template or a thrown lookup the check abstains (`checkStatus: 'error'`, score 0, `partial`) instead of passing. New export `isSpfMacroTarget`. Score impact (scan category): a chain with a macro template beside literal includes loses a `low` `void_include` penalty it should never have had (`subdomailing` 95 → 100); a chain whose ONLY include is a macro template — the common Proofpoint hosted-SPF shape (`include:%{ir}.%{v}.%{d}.spf.has.pphosted.com`) — now has `subdomailing` EXCLUDED from the scan score (renormalised) rather than scored 95, and the result is `partial`. Residual: a template beside a real risk finding is not yet disclosed (#1205).
- `check_subdomain_takeover`: every result states its sweep denominator (#1201, #973, #948). A `SweepDescriptor` — `sweptCount`, `sweepSource: 'caller' | 'builtin'`, and when they apply `requestedCount`, `truncatedTo` (the 1000-name cap cut the caller list) and `aRecordVectorSampledTo` — is stamped on the clean finding, the #948 abstention, every dangling/fingerprint finding, and the Worker wrapper's cut-probe note. The clean prose reads "among the N subdomains swept (caller-supplied|built-in list)" and says when the list was truncated. A caller list cut by the cap returns `partial: true` (not cached). A non-empty caller list that collapses to zero usable names abstains (`caller_list_unusable`, `checkStatus: 'error'`, no DNS issued) instead of silently sweeping the built-in 15 names; an empty array still means "no list". Not changed (operator decision, #1201 stays open): the `/mcp` request body cap is 10,240 bytes (`MAX_REQUEST_BODY_BYTES`) while the schema accepts 1000 names — 498 realistic FQDNs are 20,193 bytes, so only ~251 names fit per call. Score impact: none.
- `check_lookalikes`: `mailgun.org` is no longer a "disposable MX" HIGH corroborator (#1198). The same product recommends `include:mailgun.org` in `generate_spf_record` and attributes Mailgun as a mainstream DKIM provider; on a 4.5-year-old candidate with no A record the Mailgun entry was the sole cause of a HIGH stamped `confidence: deterministic`. `DISPOSABLE_MX_PROVIDERS` keeps `mailtrap.io` and the throwaway-inbox services; the new `test/audits/disposable-mx-providers.audit.test.ts` pins the list disjoint from `KNOWN_SPF_INCLUDES` (now exported) and the high-confidence DKIM providers.
- `check_lookalikes`: a wildcard-parked lookalike is no longer credited with "web presence" (#1202, #264). Every finding that carried `hasWebContent` now also carries `webPresence: 'content' | 'none' | 'parked' | 'unmeasured'`, `parkingSignals: ('parking_mx' | 'parking_ns' | 'wildcard_a')[]` and `wildcardProbe`. `parked` comes from measured DNS already in hand — an MX or NS host on a parking network (`PARKING_APEXES`, single-sourced in `shared-ns-hosts.ts`; new `isParkingInfraHost()`) — or from one new random-label A query (`_bv-probe-<random>.<candidate>`) issued only for candidates with both an A and a real MX, inside the existing phase-2 pool and deadline, counting as `parked` only when the HEAD probe also answered. A probe that is not issued, fails, times out or is inconclusive is `not_probed`, never a measured absence; `hasWebContent` keeps its exact prior values. Prose now says "Parked (…)" or "Web presence unmeasured (…)" instead of "Has web presence." for those cases. Score impact: `check_lookalikes` is `scanIncluded: false`, so `scan_domain` scores and grades are unchanged. The STANDALONE result does move: a mail-capable lookalike fronting Mailgun drops HIGH → MEDIUM; a mail-capable lookalike on parking infrastructure rises MEDIUM → HIGH. Residuals: #1206.

### Changed

- `@blackveil/dns-checks` 1.58.0 → 1.59.0, `PARITY_CORPUS_VERSION` 1.59.0 (the `check_subdomailing` and `check_subdomain_takeover` changes above live in the package's `checks/`; no `scoring/` or parity-fixture change). `SCORING_MODEL_VERSION` 1.39.0 → 1.40.0 (history entry records the `subdomailing` macro-template abstention and the standalone `check_lookalikes` severity moves). bv-web-prod re-vendor required to reach the published security reports.

- **`npm run deploy:prod`, `:staged`, `:promote` and `:triggers` now ship the main Worker
  through the `cf` CLI (SQ-256; internal/ops, Phase 5.3 of the cf migration).** Every gate
  in front of the final step is unchanged and in the same order; only that step moved from
  `wrangler deploy|versions upload|versions deploy|triggers deploy --config
wrangler.production.jsonc` to `cf deploy|workers versions create|workers deployments
create|workers triggers deploy --mode production`, run from the config-only package
  `packages/bv-dns-security-mcp/` (cf pinned there at `1.0.0-beta.9`). The injector still
  writes `wrangler.production.jsonc` for the D1 preflights, `check:bindings:prod` and
  rollback (`npx wrangler rollback --config wrangler.production.jsonc`); `deploy-private.mjs`
  drops only its generated-config deploy. `deploy:prod:promote` now requires an explicit
  version id (`-- <id>` or `BV_PROMOTE_VERSION_ID`, a UUID) and fails closed without one.
  Not yet deployed through cf: first production use is an operator action.

- Version-axis reconciliation (#1187). At the SQ-301 triage on 2026-10-04, the bv-web-prod re-vendor target was dns-checks 1.58.0 / scoring model 1.39.0, superseding the per-release re-vendor asks for dns-checks 1.56.0 (3.94.0) and dns-checks 1.57.0 (3.95.0). At that triage, in-tree dns-checks 1.53.3 through 1.58.0 had no published artifact (no tag, no GitHub Release); the artifact for dns-checks 1.58.0 was to be cut via `dns-checks-release.yml` (operator step, #1187). Going forward every CHANGELOG version names its axis: `dns-checks <X.Y.Z>`, `scoring model <X.Y.Z>`, or `v<X.Y.Z>` (see the bv-mcp-release skill).

## [3.96.0] - 2026-10-03

Single-fix release (Sidequest SQ-295, issue #1114). Package change in `@blackveil/dns-checks` 1.58.0 (parity corpus 1.58.0); scoring model 1.39.0.

### Fixed

- `check_mx`: an MX exchange that is not an RFC 1123 hostname (`MX 300 ~.`, `MX 10 *.`) is no longer counted as a present mail control (#1114). When every record is invalid the domain takes the no-MX (SPF-context) verdict, so `controlPresent` is `false`, with one `info` "Invalid MX exchange" finding naming the literals. When a valid exchange sits beside an invalid one, the invalid record is excluded from "MX records found", the IP-target pass, the dangling-MX pass and the single-MX count. "Dangling MX record" stays reserved for syntactically valid names that do not resolve. An inconclusive MX rcode still abstains before any classification.

Score impact: affected domains (an MX set made only of invalid exchanges) flip `controlPresent` from `true` to `false`, and scan-level mail-enabled severities for DKIM / MTA-STS / BIMI downgrade for them. A valid exchange beside an invalid one now also reports "Single MX record".

### Changed

- `@blackveil/dns-checks` 1.57.0 → 1.58.0, `PARITY_CORPUS_VERSION` 1.58.0 (parity fixtures carry the invalid-exchange case). bv-web-prod re-vendor required.
- `SCORING_MODEL_VERSION` 1.38.0 → 1.39.0.

## [3.95.0] - 2026-10-03

Deep codebase bug hunt (Sidequest US-9, SQ-270..292): nine read-only review slices over the whole Worker and `@blackveil/dns-checks`, then thirteen fix tickets in which every item was reproduced by a failing test before the code changed. The dominant defect class was **fail-open on an unmeasured probe**: a DoH SERVFAIL/REFUSED reached checks as an empty answer and was certified as absence, or a swallowed rejection produced a clean verdict. Package change in `@blackveil/dns-checks` 1.57.0 (parity corpus 1.57.0); scoring model 1.38.0.

### Fixed

- **Core checks abstain on an inconclusive rcode instead of certifying absence (SQ-279).** `check_mx` (MX or SPF-TXT SERVFAIL → "No MX and no SPF — spoofable" with `missingControl`; a throwing A/AAAA → "Dangling MX"), `check_ns` (host A/AAAA or SOA SERVFAIL → critical "Lame delegation" / "No SOA"; NS SERVFAIL → "No NS records"), `check_dane` (every TLSA lookup failing → "No DANE TLSA"), `check_caa` (→ "No CAA records", including the ancestor climb), `check_dnssec` (→ "DNSSEC not enabled" / "island of trust" / "chain of trust incomplete" with `missingControl`) and `check_dnskey_strength` (→ "publishes no DNSKEY") now report `checkStatus: 'error'` + `errorKind` and are excluded from the score. `src/tools/check-ns.ts` and `check-caa.ts` forward the DoH `Status`. Side effect: forwarding `Status` arms the lame-delegation `verified` claimability path (critical, −15 overall) that CHANGELOG 3.5x documented as designed but was unreachable in prod. `CheckCategorySchema` gains `dnskey_strength` (was missing; schema validation rejected that check's results) with a parity test against the category union. The `check_mx` `-all` test is anchored to the SPF `all` term.
- **DMARC multi-record handling (SQ-280).** `_dmarc` TXT strings are no longer joined before parsing: `["v=DMARC1; p=reject","other"]` no longer yields `p=rejectother` / "Invalid DMARC policy value", and two DMARC records yield the "Multiple DMARC records" finding with `controlPresent: false` (RFC 7489 §6.6.3).
- **SPF term matching (SQ-280).** `v=spf1 ptr -all` is no longer classified as a no-send policy; the deprecated-`ptr` finding matches the `ptr` mechanism as a term (not `include:ptr.vendor.com`); the SPF version string is matched case-insensitively in `check_subdomailing` (`V=SPF1` was a void include); the scanned domain's own first-party `_spf.<zone>` include no longer counts as a shared platform in the SPF trust-surface finding (core and Worker copies).
- **CSP, HSTS, NS diversity and takeover fingerprints (SQ-281).** `'unsafe-inline'` is not flagged when a nonce, hash or `'strict-dynamic'` in the same directive makes it inert (CSP3). An HSTS header with no `max-age` now yields a medium "Invalid HSTS header" finding instead of silence, and quoted `max-age="300"` parses (RFC 6797). Nameserver provider diversity groups by registrable domain (Worker: PSL; package: ccTLD second-level heuristic), so two providers under `co.nz` are no longer one provider. Render/Fastly takeover fingerprints are gated on status and headers, so a live Render app returning `{"detail":"Not Found"}` is no longer a high "possible takeover".
- **`check_lookalikes`, `check_cymru_asn`, `check_authoritative_dns_infra`, `check_root_server_set` (SQ-282).** Lookalike NS/A/MX SERVFAILs count as unresolved/unmeasured (no more "registered, no active infrastructure", and the seed's own domains are no longer labelled third-party on a seed NS SERVFAIL). Cymru ASN caps the address loop at 10 and abstains on a failed A lookup instead of a clean score-100 pass. Authoritative probe compares IPv4/IPv6 parity within one nameserver only; UDP/53 reachability is inconclusive unless actually measured; root-serial staleness needs at least two serials to pass.
- **`resolve_spf_chain` RFC 7208 conformance (SQ-283).** Diamond includes are `redundant_include` (counted) not `circular_include`; qualifier-prefixed mechanisms (`+a`, `~include:`, `-exists:`, `?mx`) are counted and followed; SERVFAIL is `lookup_inconclusive` (never `void_lookup` or "No issues detected"); expansion stops after the 10th DNS-querying term with `lookup_limit_exceeded`; `redirect=` is ignored (and noted) when an `all` mechanism is present.
- **`check_zone_hygiene`, `check_ptr`, `check_shadow_domains`, `check_resolver_consistency` (SQ-284).** Failed sensitive-subdomain probes no longer certify "No sensitive subdomains resolve publicly" (partial + info finding). The fabricated per-nameserver SOA-serial consistency pass (one recursive answer duplicated per NS) is removed. NS/SOA SERVFAIL abstains. PTR forward-confirms every PTR name (bounded) and treats lookup failure as inconclusive. Shadow-domain SPF/DMARC probe failures abstain per candidate instead of a high "fully spoofable" `missingControl`. A resolver SERVFAIL/REFUSED is recorded as an error, so four SERVFAILs read INCOMPLETE, not "all 4 resolvers agree".
- **MCP protocol hardening (SQ-285).** A bare `null` body returns 400/-32600 (was 500). `tools/call`, `resources/read` and `prompts/get` with missing or wrongly typed params return -32602 with the request id (was a TypeError → 500, and an SSE error event with `id: null`). `resources/read` with `constructor`/`toString`/`__proto__` is "Resource not found" (prototype-key lookups, also in tool-alias resolution). An object/array JSON-RPC id yields `id: null` in the error and is no longer echoed as the SSE event id. A one-element `[initialize]` batch now carries `mcp-session-id`. Scan cache keys hash the full list arguments (`subdomains`, `brand_aliases`, `candidate_domains`) instead of truncating at 64/128 chars. `SCAN_CATEGORY_COUNT` derives from `SCAN_CATEGORIES` (19, was 18).
- **Core libraries (SQ-286).** The QuotaCoordinator cleanup alarm deletes expired keys in chunks of 128 (DO storage cap; cleanup previously failed permanently past 128 keys). `sanitizeDomain` accepts UTS #39 "Highly Restrictive" CJK combinations (`東京ショップ.jp`, `mac用户.cn`, `한국어abc.kr`) while still rejecting Latin+Cyrillic/Greek; Bopomofo is detected. `cacheGet` reads the in-memory tier before KV (sub-60 s TTL entries were never hits). A KV session tombstone evicts the in-memory session (it previously re-validated after the 10-minute tombstone TTL). `withStrongRequestIdempotency` releases its claim and rethrows when the wrapped function throws (previously `in_progress` for 7 days); the persist-failure path stays fail-closed.
- **Scoring post-processing and maturity ladder (SQ-287).** Non-mail downgrade adjusters clear `missingControl` when they rewrite a finding to "not applicable", so the category is no longer zeroed (web_only no-MX host: SPF missing 85→90; SPF+DMARC missing 79→90; scores only move up). The maturity ladder reads the DMARC policy from structured metadata, so multiple records / missing or invalid `p=` no longer stage as "Hardened" (→ "Basic"). Timed-out/errored checks are excluded from profile-accumulator telemetry.
- **Fuzzing detector, analytics, alerting (SQ-288).** The 15-minute fuzzing cron reads back over the full counter TTL (raised 600→1200 s) instead of 60 s. `auth_fail` events are recorded (the `httpStatus` was never passed). Tool-failure classification is by cause (validation vs internal), not by the presence of a `domain` argument, so failures of the ~30 domain-less tools reach `real_error_count`. `queryBindingDegradation` excludes the benign `shard_below_benchmark_floor`. Alert repeat-cooldowns are armed only after a successful delivery.
- **Tenants and auth (SQ-289).** `POST /internal/tenants/scan` chunks the enrolled-domain `IN()` lookup at 90 ids (D1 100-bound-parameter cap; >100 ids was a deterministic 500). The tenant resolver denies when two active registry rows normalise to one D1 binding (`acme-corp` / `acme_corp`). A trial-key `unavailable` (QuotaCoordinator outage) returns `storageUnavailable` (503) and is not negative-cached as a 60 s 401.
- **Brand-audit pipeline (SQ-290).** Running targets are aged from claim time (stored in `completed_at` while running; no migration), the consumer's final write is guarded on `status='running'`, the claim is released before returning `'retry'` (a transient D1 error no longer loses a finished audit), the registrar deep scan throws instead of publishing `stage: 'ready'` with zero results when every call failed and keeps takeover results for apexes whose `scan_domain` failed, `medianGrade` ranks grades (`[A+, A, B]` → A), and the monthly quota unit is charged after the persistence/handoff decision instead of up front (no double charge on `async_handoff`).
- **Aggregate tools (SQ-291).** `simulate_attack_paths` and `map_supply_chain` report `unmeasured` instead of "low risk" / "no third-party dependencies" when inputs were not measured. `compare_baseline` rules are inconclusive per category when that check timed out (caps that would pass on a partial scan are inconclusive too). `analyze_drift` treats a one-sided category as not comparable (no `100→0`, no phantom "Resolved") and counts severity escalations by rank. `compare_domains` aborts in-flight scans at the budget and returns partial results. `batch_scan_async` runs with its own 90 s queue budget and exposes `incomplete`/`unscanned`.

### Changed

- `@blackveil/dns-checks` 1.56.0 → 1.57.0, `PARITY_CORPUS_VERSION` 1.57.0 (parity fixtures updated for the lame-delegation SERVFAIL case). bv-web-prod re-vendor required.
- `SCORING_MODEL_VERSION` 1.37.0 → 1.38.0.

### Deferred (operator decisions, not changed)

- Shared free-tier daily cap incremented before per-IP/minute/session checks; `discovery_mode` tier gate only checks the explicit argument; DoH edge `cacheTtl: 300` can cache an HTTP-200 SERVFAIL; the brand-audit watch cron enqueues without a tier/quota check; the sync tenant-scan fingerprint-skip never persists a row for the new cycle.

## [3.94.0] - 2026-10-03

### Fixed

- **The NXDOMAIN gate (#1128/#1152) now covers the composites and three more checks (SQ-268).** `assess_spoofability` and `simulate_attack_paths` ran SPF/DMARC/DKIM directly and reported a measured critical (spoofability about 100, feasible high/critical paths) for a name that does not exist. Both now probe the apex NS first, with the same predicate as `scan_domain` and the `check_*` tools: on a clean NXDOMAIN `assess_spoofability` returns its existing `evidenceInsufficient` shape (null score and risk level, every control `unmeasured`, `notAssessedReason: 'domain_does_not_resolve'`) and `simulate_attack_paths` returns `overallRisk: null` with a `notAssessed` object and no paths. `check_mta_sts`, `check_bimi` and `check_tlsrpt`, which emitted absence findings on an NXDOMAIN, join `NXDOMAIN_GATED_TOOLS`. The probe now always skips the secondary-resolver confirmation (a hostname input no longer adds two secondary DoH queries per call, up to 500 on `/internal/tools/batch`, and a disagreeing secondary can no longer flip a resolving name to "does not resolve"), and a gated tool's probe and check share one per-call query cache so `check_ns`, `check_dnssec` and `check_zone_hygiene` reuse the probe's NS answer. Only a clean NXDOMAIN abstains; SERVFAIL, a timeout or an error still falls through to the measured check. Resolving domains and `scan_domain` output are unchanged. Not covered, for a follow-up: `validate_fix`, `generate_rollout_plan`, `generate_dmarc_record`.
- **`check_dane_https` no longer scores "DANE without DNSSEC" (high) when the DNSSEC (AD) lookup is cut (SQ-207).** A transport error or timeout on the AD lookup was swallowed and left DNSSEC status `false`, so a TLSA answer with usage 2/3 was scored as an unsigned zone from a probe that never reached a resolver. The DNSSEC facet now abstains with an `info` finding `DNSSEC status not determined` (`errorKind: 'dns_error'`, no `missingControl`), the TLSA facet is still reported from its answer, and the result is `partial` so it is re-tried rather than cached. An answered AD=false is unchanged (a measured absence). The SMTP sibling `check_dane` has the same pattern and is not part of this change. Package change in `@blackveil/dns-checks`: needs the dns-checks release plus the `PARITY_CORPUS_VERSION` bump and a bv-web-prod re-vendor.
- **`check_dane` (SMTP) no longer scores "DANE without DNSSEC" (high) when a per-MX DNSSEC (AD) lookup is cut (SQ-264).** Sibling of the SQ-207 fix. A transport error or timeout on an MX host's AD lookup was swallowed and treated as unsigned, so a published `_25._tcp` TLSA record was scored as an unsigned zone from a probe that never reached a resolver. Such an MX host now contributes an `info` finding `DNSSEC status not determined` (`errorKind: 'dns_error'`, `inconclusive`, no `missingControl`), the TLSA finding is still reported from its answer, and the result is `partial` so it is re-tried rather than cached. An answered AD=false is unchanged (a measured absence). Package change in `@blackveil/dns-checks`: needs the dns-checks release plus the `PARITY_CORPUS_VERSION` bump and a bv-web-prod re-vendor.
- **`scan_domain`: a hung `_smtp._tls` lookup no longer takes `mta_sts` down with `tlsrpt` (SQ-266).** Both checks read `_smtp._tls.<domain>` and, on the scan path, already await ONE shared query. When it never answered, the 8s per-check kill discarded `mta_sts` too, including a graded `_mta-sts`/policy measurement it had already made. `checkMTASTS` takes a new optional `tlsRptDeadline` signal; `check_mta_sts` passes its fetch-budget deadline (750 ms inside the kill), so it stops waiting there and records TLS-RPT as not assessed (`info`, `notAssessedReason: 'dns_query_failed'`). A graded MTA-STS finding (e.g. a policy 404) now stays measured and scores as it would with a healthy `_smtp._tls`; with nothing graded (a healthy policy) the check still abstains as before (#889), now with its own findings rather than the kill's. No score change for a domain whose `_smtp._tls` lookup settles inside the per-check budget: the deadline never fires on a settled lookup, and it is inert on direct calls (no budget). No dns-checks version bump (the scoring-contract gate does not cover `checks/`).
- **Cron alerting and scan dispatch no longer fail silently (#1182).** The tenant cycle alert resolves its webhook through `resolveAlertWebhookUrl` like every other cron sender (an admin-managed URL overrides the `ALERT_WEBHOOK_URL` secret), delivers over the `bvWeb` service binding when the URL is bv-web's ingest route, and logs one structured warning (cycle id and reason, never the payload) for every non-delivered outcome. The alerting self-check, lane partial-failure and `mcp_access_rollup` provisioning alerts gain a 24h `RATE_LIMIT` KV cooldown per threshold and reason (#1164), fail-open to sending when KV is unbound or throws. The two analytics-alerting early returns (no webhook, no Analytics Engine credentials) now log instead of returning silently. `dispatchDueScans` resolves a lane's queue BEFORE `claimDue`, so an unbound queue can no longer advance a row's schedule without enqueueing it, and a `queue.send` that throws mid-loop logs the lane with claimed and sent counts instead of dropping the rest of the tick.

### Added

- **Repeat-ungraded `scan_domain` counter (SQ-214).** When the scan-cache admission
  predicate refuses an ungraded result (SQ-200), one `scan_ungraded` Analytics Engine row is
  emitted (`ungraded_not_cached`, domain fingerprint, `first`/`repeat` within 5 minutes,
  per-isolate memory). Measurement only: no caching, scoring or subrequest change; it
  informs whether a short negative TTL is worth adding.

- **Primary DoH failures are now measured (SQ-209).** Every failed PRIMARY resolver attempt
  (HTTP >= 500, non-abort network error, per-fetch timeout) emits one structured
  `DNS primary resolver failure` log line (resolver, status class, attempt, errorKind, record
  type only), and each completed scan emits ONE `doh_primary` Analytics Engine summary row with
  the attempt count and the failure counts by class (zeros on a clean scan, so a rate has a
  denominator). A separate index from `degradation`, so the binding-degradation alert is
  unchanged. Instrumentation only: no query, retry, cache or scoring change and no new
  subrequests. `dns-transport.ts` now documents the secondary semantics (secondaries confirm
  EMPTY answers only; the scan path skips them; a primary 5xx abstains by design, SQ-202 ruling
  2026-09-24, to be revisited 30 days after this counter is live). Ship note: `dns-transport.ts`
  is a bv-infra-probe watch path, so release with `deploy:infra-probe` before `deploy:prod`.

### Changed

- **Registry schema: honest docstrings for `tenant_keys.last_used_at` and `billing_events`, plus a reserved-schema fence audit (SQ-178 / SQ-210).** `last_used_at` is not tracked (NULL is never evidence a key is unused; key auth does not read `tenant_keys`) and `billing_events` is reserved (bv-mcp never writes it; billing SSOT is bv-web-prod). `test/audits/tenant-reserved-schema.audit.test.ts` fails on any new reference to those columns/tables outside the schema, migrations and an explicit allowlist unless the line carries an SQ-178 design-note pointer. `docs/tenant-ops-runbook.md` forbids using `last_used_at` for rotation/dormancy decisions. Docs and test only: no migration, no D1 write, no behaviour change.
- **`npm run deploy:infra-probe` now deploys the `bv-infra-probe` sidecar through the
  `cf` CLI (SQ-239).** The Worker's config lives in a new config-only workspace package,
  `packages/bv-infra-probe/` (`cloudflare.config.ts`, generated by `cf migrate
--bundler wrangler`); the entrypoint stays at `src/workers/infra-probe.ts` and the
  bytes shipped are unchanged (wrangler remains the bundler). The root
  `wrangler.infra-probe.jsonc` is retired (SQ-240): rollback is `npx wrangler rollback
--name bv-infra-probe`, and the sidecar deploy-drift gate reads this Worker's live
  deployment by an explicit pinned `--name` (Wrangler cannot load a cf `cloudflare.config.ts`);
  `npm run dev:multi` is removed (nothing referenced it and neither tool can load both configs). The package pins `wrangler` to an exact version that
  differs from the root's so npm nests it: `cf` discovers its delegate only at
  `<package>/node_modules/wrangler`, and a hoisted install fails `cf build`; an audit
  asserts the nested lockfile entry. Phase 3 of the cf migration.
- **hono 4.13.10 → 4.13.11 (#1180).** Upstream security fix: `serveStatic` decoded the request path a second time, letting a crafted request bypass middleware mounted on a static prefix (GHSA-5r4p-p66f-jhc7). bv-mcp does not use `serveStatic`; the bump is hygiene.
- **`@blackveil/dns-checks` 1.55.0 → 1.56.0 and `PARITY_CORPUS_VERSION` to match.** Lockstep coordination bump for the two abstention-vs-penalty check corrections in this release (SQ-207 `check_dane_https`, SQ-264 `check_dane`): a cut DNSSEC (AD) lookup no longer scores "DANE without DNSSEC". bv-web-prod must re-vendor 1.56.0 after this release deploys. Held draft #1153 previously claimed 1.56.0 and should move to 1.57.0.

## [3.93.0] - 2026-09-28

### Fixed

- **`sendFuzzingAlert` no longer drops an unparseable `ALERT_WEBHOOK_URL` silently (SQ-205).**
  It now logs one `webhook_url_invalid` warning (URL length and scheme only, never
  the value), matching `sendAlert`.

- **A `SESSION_STORE` (KV) or Durable Object coordinator outage on a valid bearer
  token now returns a retryable 503 on `/mcp`, not a 401 (SQ-234).** The JWT
  branch of `resolveTier` swallowed `StrongStateUnavailableError` and fell
  through to an unauthenticated result, so a good credential looked revoked and
  clients discarded it. It now reports `storageUnavailable` and the `/mcp` auth
  middleware answers `503 temporarily_unavailable` with `Retry-After` (same body
  as the `/oauth/token` SQ-199 503). The request is still never served at any
  tier; missing, malformed, expired or revoked tokens still return 401.

## [3.92.0] - 2026-09-28

_3.91.0 was tagged in the changelog but never deployed; this release is the first to carry its changes to production._

### Added

- **New tool: `check_llms_txt` (#1155).** A standalone, non-scoring audit of a
  domain's `/llms.txt` and `/llms-full.txt`. It reports links to external hosts
  that show dangling-service evidence (via the existing takeover sweep), install
  commands naming packages absent from npm/PyPI (a claimable name, high), and
  packages OSV lists as malicious (`MAL-`, critical). Every request goes through
  `safeFetch` with bounded caps; anything not measured is listed in
  `notAssessed`. It never affects `overall` or `grade`. Public tool count 80 → 81.
- **Subdomain-takeover findings carry the dangling record's TTL (#1154).** The
  TTL is added as `metadata.ttl` evidence only when an optional `rawQueryDNS`
  is supplied to `checkSubdomainTakeover`. It is never a score input, and it is
  omitted rather than 0 when unavailable. `@blackveil/dns-checks` 1.54.0 → 1.55.0.
  [no-scoring-change]

### Fixed

- **Individual `check_*` tools now abstain on a domain that does not exist
  (NXDOMAIN), matching `scan_domain` (#1128).** Called directly on a
  non-resolving name, `check_spf`, `check_dmarc`, `check_mx`, `check_ns`,
  `check_dnssec`, `check_dnssec_chain`, `check_caa`, `check_dkim`,
  `check_zone_hygiene`, `check_subdomain_takeover` and `check_ssl` scored the
  absence of every record as a measured negative (critical "No SPF record
  found") or a clean 100, while `scan_domain` on the same domain returned
  "Does not resolve". The apex-NS probe `scan_domain` uses is now a shared
  helper (`src/lib/apex-resolution.ts`) applied once at the `TOOL_REGISTRY`
  dispatch boundary: on a clean NXDOMAIN those tools return the #946
  not-assessed shape (`checkStatus: 'error'`, `score: 0`, `passed: false`,
  `partial: true`, no `controlPresent`/`recordPresent`) with one `info` finding
  carrying `domainResolves: false` / `notAssessedReason:
'domain_does_not_resolve'`, rendered ungraded and never cached. SERVFAIL and
  probe transport failures fall through to the check unchanged (fail-open, as
  in `scan_domain`); `check_subdomain_takeover` with an explicit `subdomains`
  list is not gated. Composite tools (`assess_spoofability`,
  `simulate_attack_paths`) call the checks directly and are not yet covered.
  `[no-scoring-change]` — the scan path is refactored, not changed.
- **`check_authoritative_dns_infra` no longer calls an unreachable Cloudflare-hosted zone
  "transient" (#1131).** The raw DNS lane runs on Cloudflare Workers, whose outbound TCP
  sockets to Cloudflare IP ranges are blocked by platform policy, so every zone on
  Cloudflare DNS failed with "transient and environmental … retrying may succeed". The
  sidecar now classifies resolved nameserver addresses against Cloudflare's published
  IPv4 and (new) IPv6 ranges before connecting: when every nameserver is on Cloudflare it
  returns `raw_dns_probe_cloudflare_network_unreachable` without opening a socket, and the
  tool says it is a platform limitation that retrying cannot change (`errorKind:
'platform_unreachable'`). In a mixed delegation only the non-Cloudflare nameservers are
  probed and an `info` finding names the ones that were not. The abstention shape
  (`checkStatus: 'error'`, `partial: true`, excluded from scoring) and all scores are
  unchanged. Requires `npm run deploy:infra-probe` for the sidecar half.
- **`check_lookalikes` now honours `format: "compact"` (#1130).** A large brand
  emits one or two findings per registered candidate — google.com returned 76
  findings in a 69,120-byte body with `format: "compact"`, which MCP clients
  rejected as over the tool-result cap, so an agent caller never saw the result.
  Compact now returns, on BOTH the text and `structuredContent` channels, every
  run-level finding (the threat rollup and scan-status notices), the 10
  highest-severity per-candidate findings, and a `compact` summary: counts of
  registered, mail-capable, brand-held and third-party candidates (derived from
  the rollup-member, `isBrandHeldRegistration` and ownership-verdict signals the
  check already emits), per-verdict counts, totals, and `truncated: true` when
  the list was capped. `score`, `passed` and the Status line are computed from
  the complete result; `format: "full"` output is unchanged. [no-scoring-change]
- **`brand_audit_get_report` without `target` now returns a real audit-level
  aggregate instead of `aggregate: null` under `passed: true, score: 100`
  (#1129).** Nothing writes `brand_audits.results_json`, so the audit-level call
  on a completed audit came back empty with a clean verdict — indistinguishable
  from "computed and empty". When `results_json` is absent the aggregate is now
  derived on read from the per-target rows: `targetStatusCounts`, a per-target
  summary (status, error, `hasPdf`, bucket counts, score), and a bucket
  `rollup` counted only over targets that completed with a measured result. The
  verdict follows the worst measured target, and the result is `partial` when
  any target was not measured. With no measured target the call abstains
  (`aggregateUnavailable: true`, `checkStatus: 'error'`, score 0,
  `passed: false`, `partial: true`) rather than fabricating a pass.
  A stored `results_json` is still returned verbatim. [no-scoring-change]
- **`deploy:whois` and `deploy:infra-probe` failed on a fresh release worktree** (#1115).
  Neither built `@blackveil/dns-checks`, whose `dist/` is a build output, so wrangler could
  not resolve the package after a clean `npm ci` (`Could not resolve
"@blackveil/dns-checks/whois"`); the main checkout hid it because an earlier build had
  left `dist/` behind. Both now run `npm -w packages/dns-checks run build` after the
  integrity gate, matching `deploy:prod`. bv-infra-probe imports the package transitively
  (`src/lib/dns.ts` → `dns-transport.ts`). A new spec derives each `deploy:*` script's
  Worker entry from its wrangler config, walks the import graph, and fails if an importer
  is bundled before the build step.

## [3.91.0] - 2026-09-24

### Fixed

- **`scan_domain` no longer caches an ungraded outage result for 5 minutes.**
  Under a total DoH outage `scan_domain` correctly returned an ungraded result
  (`score.overall: null`, `maturity.indeterminate: true`) but wrote it to the
  5-minute scan cache unconditionally, so a single transient resolver blip was
  replayed as `cached: true` — and a fully blank grade — to every caller for the
  full TTL. The scan-level cache write is now gated on `score.overall`: an
  ungraded result (the evidence gate withheld a grade) is never admitted to the
  cache, so the next call re-probes DNS instead of replaying the outage. A graded
  scan keeps caching as before, including one whose maturity ladder abstained
  (`maturity.indeterminate`, e.g. TLS unmeasured behind an edge block) and
  partial degradation (a single errored category). [no-scoring-change]
- **Poison scanner-queue messages are now logged and DLQ'd where recoverable,
  not silently dropped.** A message whose body failed the strict
  `ScanQueueMessageSchema` (chaos SQ-191, H1) was unconditionally acked with
  zero registry/tenant D1 calls and no structured log — a malformed producer
  (or a future schema change rolled out producer-first) could silently lose a
  whole cycle's messages, the SQ-169 shape again with a different cause. The
  consumer now always emits one `tenant_queue_poison_message` log
  (`category: 'tenant.queue'`) carrying the zod issue paths and a bounded,
  sanitised excerpt of the first issue message (never the raw body), attempts
  a lenient recovery parse of just `{ sub_tenant_id, cycle_id, domain }`, and
  writes the standard `queue_dlq` row (reason `schema_invalid:<issue path>`)
  when all three recover and the tenant resolves. Poison acks are folded into
  the `queue_batch` Analytics Engine row's `failureCount`.
- **`POST /oauth/token`, `/oauth/authorize`, and `/oauth/register` no longer return a bare
  500 when the OAuth `SESSION_STORE` KV read or write rejects.** SQ-192 chaos H4 measured
  that `consumeCode()`'s initial `kv.get()` in `src/oauth/storage.ts` was unwrapped: a
  rejecting KV binding threw past `handleToken()`'s only `StrongStateUnavailableError`
  catch and Hono's default (no `app.onError`) handler answered a plain 500 with no OAuth
  error shape. Every KV access in `storage.ts` that a caller depends on to distinguish a
  genuine miss from an outage (`getClient`, `putClient`, `putCode`, `consumeCode`'s read
  and both deletes, and the legacy-seed reads in the token-version/entitlement-generation
  helpers) now goes through `safeKvGet`/`safeKvPut`/`safeKvDelete`, which map a rejection
  to `StrongStateUnavailableError` while keeping a `null` miss a non-error result. The
  token endpoint already had the 503 `temporarily_unavailable` mapping wired for that
  error type; `authorize.ts` and `register.ts` gained the same catch (a redirect-carried
  `error=temporarily_unavailable` for `/oauth/authorize`'s post-validation code write, an
  inline 503 JSON body for `/oauth/register`'s client write) since they shared the same
  gap.
- **A double-delivered weekly rescan no longer creates duplicate cycles.** When Cloudflare
  delivered `0 2 * * SUN` twice, or a slow tick overlapped the next one, each invocation
  inserted its own `tenant_cycles` row and queued every due domain again (measured 2x by
  the SQ-193 chaos suite). The cycle insert is now one guarded `INSERT … SELECT … WHERE NOT
EXISTS` statement. A tenant with a cycle started within the last 6 hours is skipped with
  `tenant_weekly_rescan_skipped_duplicate` and the existing cycle id, so a double delivery
  yields one cycle and one queue message per due domain.
- **Overlapping alert sweeps can no longer both send one cycle's customer alert.** The
  `alert_sent_at` stamp had no `IS NULL` guard and was written after the webhook call, so
  two sweeps that listed the same pending cycle could both deliver it. The sweep now claims
  the cycle first (`alert_outcome = 'sending'`, guarded on `alert_sent_at IS NULL`). Only
  the sweep whose UPDATE changed the row sends, then records `sent` or `webhook_failed`.
- **A cycle whose tenant D1 cannot be read now reaches an operator.** A sub-tenant whose D1
  stayed unreadable, or whose lookup returned `Tenant not found`, logged
  `tenant_cycle_reconcile_failed` every 15 minutes and never raised an alert, because the
  6-hour settle needs a successful reconcile. Past that deadline the sweep now sends ONE
  "Tenant monitoring cycle unreconcilable" operator alert and marks the cycle
  `alert_outcome = 'unreconcilable'`, guarded so the alert is not repeated. The cycle stays
  unsettled and settles normally if the D1 recovers.

- **`dane_https`, `svcb_https` and `subdomailing` now abstain when their DNS probe never
  got an answer.** Under a DoH transport failure or timeout, the other 14 DNS-backed
  categories returned `checkStatus: 'error'` and dropped out of scoring, but these three
  caught their own failed lookup and returned a COMPLETED result that counted as measured
  evidence: a `low` "query failed" finding at 95 for `dane_https` and `svcb_https`, and for
  `subdomailing` a "No SPF record" verdict at 100, because the SPF include-chain walk
  swallowed the failed root TXT lookup. A total outage therefore read 5/19 completed instead
  of 2/19. Each now returns the not-assessed shape (`checkStatus: 'error'`, score 0,
  `passed: false`, `partial: true`, one `info` finding marked `errorKind: 'dns_error'`),
  so the category is excluded from scoring, retried and kept out of the cache. An answered
  empty or NXDOMAIN lookup is still a measured absence. Scores for domains whose lookups
  answer are unchanged (the parity corpus is unaffected). The fix is in
  `@blackveil/dns-checks` (`checkDANEHTTPS`, `checkSVCBHTTPS`, `checkSubdomailing`), so
  bv-web-prod gets it when it next re-vendors the package.
- **`check_http_security` now abstains on an exhausted redirect-hop cap instead of scoring
  the loop's last hop.** A persistent redirect loop was correctly BOUNDED by the hop cap, but
  once the cap was hit while the last response was still a 3xx, `analyzeSecurityHeaders()` ran
  on that redirect response's headers as if it were the final page — `checkStatus` stayed
  undefined (measured) and a probe that never reached the origin produced a confident "header
  missing" slate (chaos SQ-194 H3). `followRedirects` now reports `hopCapExceeded`, and the
  exhausted-cap branch abstains (`checkStatus: 'error'`, `errorKind: 'redirect_chain_unresolved'`,
  no `missingControl`) so `scan_domain` excludes `http_security` (absent, not zeroed) the same
  way the existing 503/blocked-probe/deadline branches already do. The wrapper's dual-fetch
  redirect cap (`src/tools/check-http-security.ts`) now imports the package's
  `MAX_REDIRECT_HOPS` (exported as `HTTP_SECURITY_MAX_REDIRECT_HOPS`) instead of hardcoding a
  separate, larger cap of its own. A chain that resolves within the cap is unchanged. A hop
  that was _cut_ is not a loop. That covers a spent fetch budget, a stalled hop that aborted or
  timed out, and a refused (SSRF/robots) redirect target. The wrapper's pre-probe used to hand
  the package a synthetic 3xx that it re-served on every follow-up hop, so a stalled hop under
  `scan_domain` was reported as `redirect_chain_unresolved` and dropped from the score. Now,
  when a pre-probe hop throws, the package's follow-up hop fails the same way, and the category
  stays measured from the last 3xx that did answer (#674). The abstention fires only after the
  full hop cap of real 3xx answers. (SQ-208)
- **Two silent misconfigurations now log instead of degrading invisibly.** A malformed
  `SCORING_CONFIG` JSON env var made `parseScoringConfig` return
  `DEFAULT_SCORING_CONFIG` from the `JSON.parse` catch before the warn path ever ran
  — the same silent-override class as the previously-fixed inert `coreWeights`
  override. It now emits one structured warning (`category: 'config'`,
  `result: 'scoring_config_invalid_json'`), bounded and never echoing the raw config
  text, at most once per isolate via the existing memoization. Separately, an
  unparseable `ALERT_WEBHOOK_URL` made `sendAlert`'s `catch` around `new URL()`
  return `false` without ever calling `fetch` or `logError`, dropping every operator
  alert with zero trace. It now logs once per call (`category: 'alerting'`,
  `result: 'webhook_url_invalid'`), recording only the URL's length and scheme, never
  the URL value itself. Measured by chaos SQ-195; fixed by SQ-203. Both behaviors
  (still defaulting/still returning `false`) are unchanged — logging-only fixes.

## [3.90.0] - 2026-09-24

### Fixed

- **An unrecognized cron trigger no longer runs the tenant sweep.** `routeCron`
  had no `'unknown'` route: any cron string that didn't match a named branch
  — garbage, a typo in `wrangler.jsonc`, or a new trigger added before its
  dispatch branch — fell into the same `'periodic'` fallback as the legitimate
  15-minute sweep and silently ran `handleTenantCycleAlerts` plus the other
  periodic handlers, with no distinct log line (chaos SQ-193 H4). `routeCron`
  now maps only the actual 15-minute cron to `'periodic'`; every other
  unmatched cron returns `'unknown'`, and `scheduled()` responds to it by
  logging one structured warn (`category: 'cron'`, `result: 'unknown_cron'`,
  the cron string) and running no handler at all.
- **A `persist_failed` DLQ row now carries its cause.** The tenant scanner-queue
  consumer's catch around the scan-persist call discarded the thrown error, so a
  `queue_dlq` finding from a failed tenant D1 write could not distinguish a
  constraint violation from a timeout or a size limit. The consumer now logs the
  error's name and a bounded, sanitised message (`category: 'tenant.queue'`,
  cycle id, domain hash) and carries the same sanitised reason into the finding's
  `detail` and `metadata.reason`.
- **Weekly-rescan queue-send failures are now alertable, not console-only.** A failed
  `BV_SCANNER_QUEUE.send` during the Sunday dispatch (`tenant_weekly_rescan_queue_send_failed`)
  logged via `logError` only, so it never reached the `bv_dns_security_mcp` Analytics Engine
  dataset and was invisible to `queryRecentAnomalies`/the daily digest, unlike the consumer's
  `queue_batch` rows. `handleTenantWeeklyRescan` now also emits one fail-open `queue_batch` AE
  row per affected cycle (handler `tenant_weekly_rescan_queue_send`, outcome `error`,
  aggregate failure count — no domain names) via the same writer the queue consumer uses.

### Added

- **A bv-mcp-owned access-log database, and a deploy gate for it (SQ-187).**
  `mcp_access_log` and `mcp_access_log_audit` still live on `bv-intelligence`,
  which is bv-web-prod's decommissioned database; bv-mcp is its only writer. This
  release ships the repo half of moving them to a new D1, `mcp-access-log-v1`,
  behind the unchanged `INTELLIGENCE_DB` binding. The operator runs the cut-over
  itself (`docs/operator-runbook.md` §3a); no `src/` code changes.
  - `scripts/access-log/sql/0001_baseline.sql` is the new database's schema. It
    is copied from the live DDL, because the live table drifted from
    `scripts/intelligence/sql/0001`–`0003` (`ip_masked NOT NULL`, a different
    index set).
  - `scripts/access-log/copy-from-intelligence.mjs` is the operator copy tool.
    Its `--bulk`, `--delta`, `--verify` and `--replay-erasures` modes page by id
    and emit literal-value INSERTs that preserve each row's `id` and
    `created_at`. It only ever runs a single `SELECT` against either database.
  - `scripts/access-log-schema-preflight.mjs` now runs in `deploy:prod`,
    `deploy:prod:staged` and `scripts/deploy-private.mjs`. It refuses a deploy
    whose `INTELLIGENCE_DB` lacks any column the Worker writes. Before this gate,
    repointing the binding at an unmigrated database would have made every
    fire-and-forget access-log insert fail with no alert.
  - Tests exercise the gate and the copy against real (Miniflare) D1 databases.
    The gate's column list is pinned to the Worker's `ACCESS_LOG_COLUMNS`.
- **`bv-scanner-queue` dead-letter queue support** (private-config injector, bindings
  check, runbook). SQ-169 found `bv-scanner-queue` had no dead-letter queue: when the
  consumer exhausted `max_retries=3` on the 09-13 and 09-20 tenant cycles, 260 of 500
  messages were dropped with no marker anywhere. `scripts/inject-private-config.cjs`
  already passes a consumer's `dead_letter_queue` field through untouched (the queues
  merge is a wholesale replace, not per-field), now covered by a unit test and shown in
  `wrangler.private.example.jsonc`. `npm run check:bindings:prod` warns — without
  failing — when the `bv-scanner-queue` consumer has no `dead_letter_queue`, since the
  operator must create the queue first. The tenant-ops runbook gains a "Dead-Letter
  Queue Setup" subsection with the `wrangler queues create` command and how to inspect
  dead letters.

## [3.89.0] - 2026-09-24

### Added

- **Read-only tenant D1 schema-drift checker** (`npm run check:tenant-schema`,
  `scripts/tenants/check-schema-drift.mjs`). Tenant migrations are applied as raw SQL at
  provisioning time with no ledger, so a migration added later never reached an existing
  tenant database and nothing noticed: on 2026-09-24 production was missing registry
  migration 0003 (`sub_tenants.routing_mode`) and tenant migration 0002
  (`idx_findings_scan_id`, the index whose absence caused the weekly-cycle stall below). The
  checker derives the expected tables, columns and indexes from the migration files and
  compares them with the live `sqlite_master` and per-table `pragma_table_info` (D1 refuses
  the joined form and any pragma on its internal `_cf_KV` table with `SQLITE_AUTH`), never
  runs DDL, and exits non-zero naming each missing object. The tenant-ops runbook gains a
  "Schema Drift" section with the operator apply command.

### Fixed

- **The weekly tenant rescan completes again. It had stalled at 240 of 500 domains since
  2026-09-13.** Since 3.76.1 every scanner-queue message recounts the whole cycle's completions.
  The count matched findings by `scan_id` alone. On a tenant database missing
  `idx_findings_scan_id`, each count was a full `findings` scan per cycle scan: 9.0 s and 24M
  rows at 240 scans, measured on production. Tenant D1 writes then failed. Findings writes went
  partial from about 170 scans. The remaining messages exhausted their queue retries and were
  dropped. Every findings-per-scan count in the consumer probe, the progress sync and the
  cycle-alert reads now also matches the scan's domain. The base-schema domain index keeps each
  count bounded (62 ms / 52k rows unindexed for the same count). The cycle-alert findings read
  now joins from the cycle's scans. Its previous form correlated an `IN` subquery with every
  findings row and exceeded D1's CPU limit on a 500-scan cycle even with the index present.
- **A monitoring cycle that cannot complete now settles and alerts instead of staying open
  forever.** The queue drops a message after its retries without leaving any marker, so such a
  cycle never reached its expected total. It never alerted and was re-reconciled every 15
  minutes. The 15-minute sweep now settles a cycle still short six hours after it started:
  every domain that never reported counts as errored. The cycle then goes through the normal
  diff alert, which compares only the domains that were measured. One operator alert (`Tenant
monitoring cycle settled partial`) goes to `ALERT_WEBHOOK_URL`. On the first sweep after
  deploy this settles the two stalled production cycles from 2026-09-13 and 2026-09-20.
- **Tenant scan snapshots no longer persist `maturity_stage: 0` for domains that don't resolve.**
  `toTenantScanSnapshot` (`src/tenants/scan-snapshot.ts`) only nulled the stage when
  `maturity.indeterminate === true`, so an ungraded scan (NXDOMAIN / SERVFAIL / no-records —
  `score.overall: null`) whose `maturity` carries a placeholder `stage: 0` with no
  `indeterminate` flag (`buildNonResolvingResult` / `buildDnsBrokenResult` in
  `src/tools/scan-domain.ts`) was stored with the same `maturity_stage` value the ladder uses
  for a genuinely "Unprotected" domain, so tenant trend/dashboard queries counted dead domains
  as unprotected. The stage is now `null` whenever `score.overall` is `null`; a real "Stage 0 —
  Unprotected" scan (score present) still persists `0`.

## [3.88.1] - 2026-09-24

### Fixed

- **`check:bindings` / `check:bindings:prod` no longer echo plaintext `vars` values to the
  terminal or CI log** (#1113, defence-in-depth for #1073). `wrangler types` prints the whole
  generated `Env` interface including every `vars` value, and that inherited stdout was the
  channel the 3.85.0 deploy disclosure went through. The new `scripts/check-bindings.mjs`
  captures that stdout, prints only `bindings check: OK (N vars, M bindings)` computed by key
  shape from the still-written, gitignored `worker-configuration.d.ts`, then runs `tsc --noEmit`
  exactly as before. What is checked is unchanged; deploy call sites, production config handling
  and the private-config secret gate are untouched. Tooling only; no runtime code, no scoring
  change.

## [3.88.0] - 2026-09-24

### Fixed

- **`check_lookalikes` now recognises a brand's own live-mail defensive registrations held at
  the brand's own corporate registrar, instead of labelling them third-party impersonation and
  telling the customer to report them for takedown** (#1108). Two defects: the HTTP redirect
  that enrichment's existing HEAD probe already observed was never passed to
  `isBrandHeldRegistration()`'s defensive-shape leg in this tool (only `brand_audit` wired it),
  so a defensive name with live catch-all mail could never match; and the brand-held check
  iterated only the `SAME_ENTITY_RDAP_CAP` (10) same-entity list, so on a seed with more
  mail-capable candidates the rest were never checked. The 3xx `Location` is now recorded from
  the existing `safeFetch` HEAD (`redirect: 'manual'`) — read, never followed, so no new egress
  — and the brand-held check runs over every enriched candidate. Ruling A holds: leg 1 still
  requires the registry-published brand-protection registrar ID (or an enterprise-gated NS
  set); the ownership verdict stays `third_party` and the threat observation keeps its
  calibrated severity — only the attribution wording changes. Known limit: a candidate whose
  HTTPS root times out and redirects only over plain HTTP is still missed (`safeFetch` is
  https-only by policy). Attribution wording only; no scoring change.
- **`check_subdomailing` no longer treats a THROWN DNS lookup as SubdoMailing takeover
  evidence** (#1103). `probeIncludeDomain` had three fail-open sites: a thrown CNAME-target `A`
  lookup manufactured a `critical` `dangling_cname`, a thrown per-nameserver `A` lookup
  manufactured a `high` `dangling_ns`, and a thrown TXT lookup manufactured a `low`
  `void_include` — a single transient resolver timeout on a customer's SPF include could read
  as "an attacker could claim this resource and send authenticated email as the target domain."
  Only an ANSWERED-EMPTY (`[]`) lookup is now evidence of non-resolution; a throw surfaces as
  `unmeasured` and produces no finding, though a genuine answered risk on a sibling lookup still
  reports normally. The clean "No SubdoMailing risk detected" verdict no longer claims every
  include "resolves correctly" when some were unmeasured, and `check_subdomailing` now abstains
  (`checkStatus: 'error'`, excluded from scoring) when every include in the chain was
  unmeasured, matching the `check_subdomain_takeover` precedent (#956/#1006). SCORE-BEARING only
  on a domain whose SPF include chain hits a thrown DNS lookup during the probe phase —
  `SCORING_MODEL_VERSION` 1.37.0, `@blackveil/dns-checks` 1.53.3. (in-tree version at the time; no `dns-checks-v1.53.3` artifact was ever cut — see the Unreleased note)
- **The `check_ssl`/`check_http_security` redirect chain now shares the SAME ONE timeout
  budget as the HEAD+GET pair that precedes it, instead of a fresh `timeoutMs` per chain/hop**
  (#1093, follow-up to #1088). `check-ssl`'s `followHttpsRedirectChain` re-armed a full
  `AbortSignal.timeout(timeoutMs)` at chain-entry regardless of what the HEAD (and any GET
  fallback) had already spent; `check-http-security`'s `followRedirects` re-armed a fresh
  `timeoutMs` on EVERY hop. Both now compute what's LEFT of the check's total `timeoutMs` from
  the HEAD start and pass that remaining budget through; below the existing
  `GET_FALLBACK_MIN_BUDGET_MS` floor a hop is never issued. In `check-http-security`, a hop cut
  by the deadline no longer falls through to `analyzeSecurityHeaders()` on whatever headers the
  abandoned hop was still holding (which would have scored a probe that never reached a final
  page as a real "missing header" finding) — it now abstains via the check's existing
  `transientUnmeasured`/`checkStatus: 'timeout'` lane, the same shape a caller-thrown timeout
  already used. `check-ssl`'s existing `unresolved`/`timeout` outcome is unchanged in shape,
  only in how the deadline is computed. The SSRF-rejection (non-abort error) path in both
  checks is untouched — it still falls out of the loop and analyzes whatever headers are
  already held. Not score-bearing — no `SCORING_MODEL_VERSION` bump. `@blackveil/dns-checks`
  1.53.2.
- **The `check_ssl`/`check_http_security` HEAD→GET fallback now shares ONE timeout budget
  instead of re-arming a fresh one for the GET** (#1088). A HEAD probe that had already
  consumed most of its `timeoutMs` still handed the GET fallback a full fresh copy of that
  same budget, so a refused-HEAD origin could push the HEAD+GET pair to roughly 2x the
  intended per-fetch budget. The GET now receives only what remains
  (`Math.max(0, timeoutMs - elapsed)`); below a 250ms floor it is skipped entirely and the
  check falls back to its existing HEAD-status abstention. Not score-bearing — no
  `SCORING_MODEL_VERSION` bump. `@blackveil/dns-checks` 1.53.1.
- **`deploy:whois` and `deploy:infra-probe` deployed straight to `wrangler` with no freshness
  or release-tag proof** (#1082). Both now run the same `check:deploy-freshness` (checkout not
  behind `origin/main`) and `check:release-integrity` (`HEAD` at a tag) gates `deploy:prod`
  runs, from the repo root, before their own `wrangler deploy`. `check:sidecar-freshness` is
  deliberately not wired into either — it exists to block the MCP Worker deploy on the
  sidecars being current, so adding it to a sidecar's own deploy would block the exact command
  that fixes staleness. Reuses the gates' existing one-shot overrides
  (`BV_ALLOW_STALE_DEPLOY=1`, `BV_ALLOW_UNPINNED_DEPLOY=1`); no new override needed.
- **`deploy-prod.yml`'s "Deploy infra probe worker" step still called `wrangler deploy` directly**,
  bypassing the `deploy:infra-probe` gates added in #1082 (#1095). The step now runs
  `npm run deploy:infra-probe`, in the same position (before the main Worker deploy, since its
  `BV_INFRA_PROBE` service binding resolves by name) and with the same `env`.

### Changed

- **`check_root_server_set`'s "Root zone serials differ across roots" finding now explains the
  propagation window**: root operators pick up a new root-zone publication at slightly different
  times, so serials one publication apart are expected and benign; the finding now says so, tells
  the reader to re-run later (a persistent or large gap indicates stale data), and appends the
  observed per-root serials so it is self-dismissable without a follow-up lookup. Wording only —
  no change to severity, scoring, or pass/fail logic (#1083).

## [3.87.0] - 2026-09-23

### Added

- **`check_authoritative_dns_infra` and `check_root_server_set` now issue real DNS-over-TCP
  queries** against a target's own nameservers (authoritative lane) and a rotating 3-of-13
  sample of the root servers (root-server-set lane), instead of returning reference data or a
  provisioning stub. Measured when contact is proven by an AA=1 answer: UDP/TCP-53
  reachability, the authoritative AA flag and recursion exposure, SOA-serial consistency,
  direct DNSKEY/RRSIG presence, EDNS0/TCP-fallback handling, zone-transfer (AXFR) refusal,
  unsupported-query refusal, IPv4/IPv6 transport parity, and — for the root-server-set lane —
  the observed root NS set, root glue-vs-hints match, parent/child delegation agreement, and
  cross-root SOA-serial convergence. `official_root_hints_match` now passes only alongside a
  live authoritative observation, never on a bare comparison against this Worker's own
  embedded hints table.
- **AXFR and CHAOS (`version.bind`/`id.server`) active probes, gated to authenticated
  callers.** AXFR is sent only as a first-frame refusal test — the socket is closed
  immediately after the first response frame, so no zone data is ever transferred, stored, or
  logged. Anonymous and free-tier callers on the zero-auth `/mcp` surface produce zero
  AXFR/CHAOS traffic; the 5-minute result cache (both the direct tool and `scan_domain`'s
  `authoritative_dns_infra` profile) is partitioned on the gate so an authenticated result is
  never served back to an anonymous caller, or the reverse, within the TTL.

### Fixed

- **`check_ssl` retries a refused HEAD with GET, and no longer scores a HEAD 405 as a missing
  HSTS header** (#1086, #1087). An origin that refuses HEAD but serves GET is now measured
  instead of abstaining, using the same GET fallback `check_http_security` already had. A 405
  that GET cannot rescue now abstains (excluded from scoring) instead of emitting a scored
  `No HSTS header`. `SCORING_MODEL_VERSION` 1.36.0, `@blackveil/dns-checks` 1.53.0.
- A probe that received TCP/53 responses but none proved authoritative (AA=1) for the zone —
  the signature of a middlebox transparently intercepting TCP/53, not a genuine answer — no
  longer publishes a fabricated pass. Both lanes now abstain explicitly
  (`raw_dns_probe_no_authoritative_answer` / `root_server_set_probe_no_authoritative_answer`)
  instead of silently omitting every verdict-shaped field with no error, which the analyzer
  had been reading as a self-consistent hints match.

### Changed

- The two new no-contact / no-authoritative-answer abstention codes report `inconclusive:
true` without `unprovisioned: true` — a dropped connection or an intercepting middlebox is
  transient and worth retrying, unlike a genuinely unprovisioned sidecar lane.
- Root-zone SOA-serial divergence across sampled roots is reported as measured (no
  convergence tolerance for legitimate multi-minute root-zone-push skew) — an open decision.
- The public surface (tool descriptions, MCP `instructions`, README, the VS Code extension
  README, `docs/scoring.md`, `docs/troubleshooting.md`) now describes what the two infra tools actually measure instead
  of the withdrawn UDP/BGP/RPKI/vantage-evidence claim. "All checks are passive and
  read-only" is no longer true for authenticated callers of `check_authoritative_dns_infra`
  (it also runs an AXFR-refusal test and CHAOS disclosure), and both infra tools now query
  nameservers directly over TCP/53, so it has been reworded accordingly; every check
  remains read-only.

## [3.86.1] - 2026-09-21

### Fixed

- **`check_authoritative_dns_infra` published 100 / passed for root-server hostnames that
  nothing had probed.** The `bv-infra-probe` sidecar's raw DNS lane issues no query, yet for
  a root hostname it returned `matchesOfficialHints: true`, `ipv4Ipv6Parity: true` and
  `ptrRecords: [hostname]` — its static hints table compared with itself, and the input
  echoed back as its own PTR — beside `live_raw_dns_probe_not_configured`. Three capabilities
  counted as passed, so the #696 `measuredNothing` guard never fired and the result read
  "satisfied all conclusive capability checks" at `confidence: deterministic`; under
  `profile: 'authoritative_dns_infra'` that category is the whole grade. Two layers, because
  the sidecar deploys separately: the sidecar now returns hint addresses as reference data
  only, and the analyzer discards every raw-DNS-lane claim (pass or fail) from evidence whose
  own `errors` report that lane unconfigured. Routing, RPKI, vantage and RIR/RDAP evidence is
  untouched. Root hostnames now abstain exactly like any other hostname (`checkStatus:
'error'`, excluded from scoring); no other target's result changes. Ship with
  `npm run deploy:infra-probe` as well as `deploy:prod`.

- **`check_root_server_set` published 100 / passed for a root zone nobody queried.** Same
  sidecar, same shape: its root-server-set lane reports
  `live_root_server_set_probe_not_configured`, yet returned `observedRootServers` (a copy of
  the hints), `glueMatchesHints: true` and `parentChildDelegationMatches: true`, and its
  `rootHints` is the same module the analyzer compares against — four capabilities "passed"
  on constants, and the tool had no `measuredNothing` guard at all. The sidecar now returns
  `rootHints` only; the analyzer withholds every cross-root claim from a lane that reports
  itself unconfigured; and the tool abstains (`checkStatus: 'error'`, `score: 0`,
  `partial: true`) when nothing was conclusive, naming the provisioning state as #1054 did
  for hostnames. One deliberate asymmetry: a hints MATCH from an unconfigured lane is the
  checker agreeing with itself (inconclusive), while a MISMATCH is two deployed tables
  disagreeing and still fails, as #828 settled. A probe that reports no such error is graded
  exactly as before. `scan_domain` under `profile: 'authoritative_dns_infra'` is unchanged —
  it already graded `null`, because the hostname half abstained.

## [3.86.0] - 2026-09-21

### Fixed

- **`ALERT_WEBHOOK_URL` no longer prints in full on every production deploy.**
  It was a plaintext `vars` entry, and `wrangler types --config
wrangler.production.jsonc` (`check:bindings:prod`, run right after the
  private-config injector) renders every plaintext var inline — so the
  webhook URL, a capability secret whose path token alone is sufficient to
  post to the ops alert endpoint, was re-disclosed to the terminal and any
  captured deploy log on every `deploy:prod`. It is now required to be a
  Worker secret instead: `scripts/inject-private-config.cjs`'s
  `assessAlertWebhookSecretGate` fails the deploy closed unless `wrangler
secret list` shows it provisioned, and fails closed with a different
  message if it is (still, or also) present in `vars` — a binding name
  cannot be both a var and a secret (`wrangler secret put` rejects the
  collision with `[code: 10053]`). A one-shot `BV_ALLOW_MISSING_ALERT_SECRET=1`
  covers the transition deploy (var removed, secret not yet provisioned),
  logging a loud warning that the fallback is unverified for that deploy
  only; the dynamic bv-web-prod lookup (`resolveAlertWebhookUrl`) is
  unaffected and still tried first. No runtime change — a secret and a var
  are both plain `env` properties. Migration steps:
  `docs/operator-runbook.md` §8.

- **`npm run typecheck:tests` is now hermetic — it no longer reads `+2` on a dev checkout
  whose tree CI grades clean.** `wrangler types` folds the key names of a local `.dev.vars`
  into the generated `Env` as **required `string`** members. A dev checkout has that file and
  CI does not, so the identical source tree counted 522 test-tree errors locally against a
  520 baseline while `typecheck-tests` stayed green on `main`. The two extras were the same
  shape in both files: `TestEnv = typeof env & { OAUTH_SIGNING_SECRET?: string }` intersects
  to a _required_ `string` once `.dev.vars` contributes that key, so
  `{ ...env, OAUTH_SIGNING_SECRET: undefined } as TestEnv` stopped overlapping and raised
  `TS2352` (`test/chaos/oauth-misconfiguration.chaos.test.ts:85`, `test/oauth/token.spec.ts:385`).
  The delta belonged to no branch's diff, yet every branch inherited it, and it blocked three
  unrelated tickets whose verification re-runs this gate locally. `scripts/ci/typecheck-tests.mjs`
  now generates the test project's env types itself with an empty `--env-file`, from tracked
  `wrangler.jsonc` only, into `node_modules/.cache/bv-mcp/` — so it never clobbers the
  repo-root `worker-configuration.d.ts` that `npm run typecheck` and editors use. It also
  prints the generator's content hash, which is the one-glance local-vs-CI comparison the
  original investigation lacked. Verified on wrangler 4.131.1 with and without a `.dev.vars`
  present: same hash, same counts (520 / 17 / 537), rc=0 both ways. The baseline is unchanged
  — the delta was a machine-local artifact and banking it would have hidden the next real
  error. (#1068)

- **The OAuth register rate-limit specs no longer depend on where the wall clock happens
  to be.** `test/oauth/register-rate-limit.spec.ts` intermittently saw `201` where the 11th
  registration from one IP must be `429` — it failed the v3.85.0 release run and passed on a
  re-run of the identical commit. The limiter counts into an aligned window
  (`Math.floor(now / windowMs) * windowMs`), so a burst that crossed a minute boundary was
  split across two counters and the request past the limit was legitimately admitted; the
  assertion, not the limiter, assumed one window, which is why exposure grew with runner
  load. Both files now pin `Date.now` inside a single window several minutes ahead of real
  time, so neither the caller's window choice nor the coordinator's expiry judgement can move
  mid-burst, and the boundary crossing itself is asserted by a dedicated test instead of being
  met by accident. Production rate-limit semantics — the limit, window length, key shape and
  429 body — are unchanged; the fixed-window burst-at-boundary behaviour is intended.

## [3.85.0] - 2026-09-20

### Fixed

- **`check_dnssec` no longer reports a DNSSEC defect it never measured.** When the
  primary resolver reports `AD=false` on a signed zone, the check asks Google DoH for a
  second opinion, because the AD flag is known to flap between resolver edge nodes. That
  confirmation helper returned a bare boolean, so "Google answered `AD=false`" and "Google
  never answered" (a non-2xx, a transport error, a timeout, or a body over the cap) were
  the same value. The caller cleared the finding only on `true`, so a probe that never
  reached Google left a high-severity, Core-tier `DNSSEC validation failing` penalty
  standing on a zone whose validation state was never established — inverting the reason
  the probe exists, since a lone `AD=false` is precisely the reading it was added not to
  trust. The helper now returns three states and the caller abstains when the second
  opinion is unavailable, using the same retryable, non-cacheable shape the package uses
  for a transient DNS failure (`checkStatus: 'error'` + `partial`), which keeps the
  category OUT of the score by renormalization rather than zeroing it. Measured across 55
  signed domains before the change: the probe is reached on 0.45% of observations and
  failed 0 times in 460 attempts (p95 862ms against a >=3000ms budget), so this moves no
  scores in steady state — its value is that the failure mode is correlated, and a Google
  DoH outage would previously have penalized every affected signed domain at once,
  silently and with no retry.

- **The client-IP header audit lane can now fire on a low-traffic day, and its runbook
  command runs as printed.** Two defects in the detector added for the zone-config
  regression. First, below the 20-row sample floor the verdict is `unknown`, and `unknown`
  pages nobody — so a day with too few rows resolved to silence. The floor turned out to
  sit closer to real daily volume than its reasoning assumed: day buckets from the original
  investigation include 8 rows at 100% missing and 11 rows at 100% missing, both total
  outages of client-IP attribution, and neither was reported. Both the alerting lane and
  the daily digest now retry once over a 168h window when the 24h read is below the floor,
  and report the window the verdict was actually computed over. Second, the runbook string
  the alert prints (`npm run audit:client-ip-headers`) passed no arguments, while the
  script requires `--config` and `--database` and collapsed every failure into
  `audit_failed` — so the exact command a paged operator would type returned a guaranteed
  non-answer wearing the same word (`unknown`) as the genuine low-sample verdict. The npm
  script now supplies both flags, the runbook names them, and a usage error is reported
  distinctly as `invalid_usage`; other failures still redact, since they may carry paths or
  credentials.

## [3.84.0] - 2026-09-20

### Added

- **The DoH response code (RCODE) is now available to callers of the DNS record
  helpers.** A DoH endpoint answers HTTP 200 for SERVFAIL and REFUSED exactly as it does
  for NOERROR, carrying the difference only in the JSON `Status` field — so
  `queryDnsRecords`' `string[]` projection rendered "the resolver could not answer"
  byte-identically to "this name publishes no such record". A `_dmarc` SERVFAIL therefore
  reached the DMARC classifier as a measured absence, zeroing a Core category for a domain
  whose record may be fine, underneath the `checkStatus`/`isCheckMeasured` abstention
  discipline that would otherwise have excluded it. New siblings
  `queryDnsRecordsWithRcode` / `queryTxtRecordsWithRcode` return
  `{ records, rcode, inconclusive }` from the same single lookup; `queryDnsRecords` and
  `queryTxtRecords` are unchanged for the call sites still on them. `@blackveil/dns-checks`
  gains the shared rule behind it — `isConclusiveRcode` / `isInconclusiveRcode`
  (NOERROR and NXDOMAIN are conclusions, every other rcode is not), `DNS_RCODE`,
  `describeRcode`, and `buildRcodeAbstentionResult`, which maps an inconclusive rcode onto
  the existing abstention shape (`checkStatus: 'error'` + `errorKind: 'dns_error'`, never
  `missingControl`). Additive: no check reads the new signal yet.

### Changed

- **`@blackveil/dns-checks` bumped 1.51.0 -> 1.52.0 so the vendored tarball cannot reuse a
  version number across differing content.** Two changes in this Unreleased block edit the
  package's own source (the DMARC docstring/dead-branch fix and the missing-control
  declarations) while it still carried 1.51.0, so "1.51.0" would have denoted two distinct
  trees — and bv-web-prod vendors this package as a tarball, where the filename is not
  evidence of contents. `PARITY_CORPUS_VERSION` is bumped in lockstep, as its own contract
  requires ("Must equal the package version", asserted by both repos' version-lock).

### Fixed

- **A secondary resolver that could not answer could overwrite a primary that had.** The
  empty-result confirmation path replaces the primary DoH response wholesale, rcode
  included, and both a NOERROR-with-no-answers and a SERVFAIL arrive as HTTP 200 with an
  empty answer set — so the swap was invisible in the data. `confirmWithSecondaryResolvers`
  now prefers a secondary that concluded over one that returned SERVFAIL/REFUSED, and
  `queryDns` keeps a conclusive primary rather than adopting an inconclusive confirmation.
  The reverse correction — an inconclusive primary fixed up by a secondary that answered —
  is unchanged. Only the direct `check_*` path is affected; `scan_domain` sets
  `skipSecondaryConfirmation`.
- **`check_dane` read rcodes other than SERVFAIL/REFUSED as a measurement.** Its
  empty-MX corroboration now uses the shared `isInconclusiveRcode` rule, so a FORMERR,
  NOTIMP or other non-conclusion on the MX lookup abstains instead of reporting SMTP DANE
  as not applicable. NOERROR and NXDOMAIN behaviour is unchanged.
- **`check_dmarc`'s docstring claimed a SERVFAIL conversion the Worker path never ran,
  and a dead branch kept a bv-web-prod-only convention alive after nothing set it.**
  `src/tools/check-dmarc.ts` said SERVFAIL was converted to a structured result via
  `buildDnsErrorResult` — untrue since the DMARC tree walk never throws for it; the RCODE
  seam (previous entry) catches it first via `buildRcodeAbstentionResult`, before this
  wrapper is reached. The docstring now names the actual mechanism.
  `packages/dns-checks/src/checks/check-dmarc.ts`'s tree walk also caught a thrown error's
  `dnsStatus === 3` (NXDOMAIN) — a convention from bv-web-prod's own DoH resolver, which
  was confirmed (read against its `origin/main`) to never construct that value: NXDOMAIN
  is a normal, non-throwing return there too, exactly as on the Worker path. Dead on both
  runtimes; removed rather than documented as a cross-runtime contract. Behavior is
  unchanged: NXDOMAIN and NODATA already both continued the tree walk.
- **Three high/critical findings zeroed a category by prose alone, outside the audit that
  governs everything else.** `missing-control-intent.audit.test.ts` (added for the DNSSEC
  `github.com`/`missingkids.org` hazard) is scoped to `packages/dns-checks/src/`, so the
  equivalent risk in this repo's own `src/` tree — `authoritative-dns-infra/delegation-
analysis.ts`'s "In-bailiwick nameserver glue is missing" (`ns`), `check-shadow-
domains.ts`'s "Shadow domain fully spoofable" (`shadow_domains`), and `ns-analysis.ts`'s
  "No NS records found" (`ns`, critical in every profile) — sat outside it, reworded to
  wording without a trigger word by anyone at any time silently un-zeroing the category
  with nothing to notice. All three, plus `check-spf.ts`'s "No SPF record found" and the
  four RFC 8461 conformance findings in `mta-sts-analysis.ts` that were already intended to
  zero their category but did so on prose alone, now declare an explicit
  `missingControl: true`, matching the structural pattern SQ-68 established for DNSSEC and
  DMARC. `test/audits/missing-control-intent-root.audit.test.ts` (added alongside this
  fix) covers the root tree's ~296 `createFinding` call sites the same way the package
  audit covers its own. `src/tools/check-dkim.ts`'s `applyProviderDkimContext` no longer
  identifies the DKIM "not discovered" finding by matching its title text — a reword there
  used to silently stop the provider-informed downgrade with no error — it now matches the
  finding's structural `detectionMethod: 'selector-probing'` metadata, pinned by
  `test/audits/dkim-title-coupling.audit.test.ts`. No score moved: every migrated finding
  already zeroed its category on its existing prose before this change.

## [3.83.0] - 2026-09-19

### Fixed

- **Brand-audit PDF bytes varied across identical renders** (#1049). pdf-lib stamped
  the real wall clock into the document's `CreationDate`/`ModificationDate` even when
  the render was given an injected clock, so byte-level determinism only held when two
  renders landed in the same second. `renderBrandAuditPdf` now pins both metadata
  dates to the injected `now`, and the determinism test asserts full byte equality
  instead of length equality.
- **A single-edit typosquat's lookalike score depended on the brand name's length**
  (#1038). `domainLabelSimilarity` normalized edit distance by the longer label, so
  one edit against a 5-char brand scored 0.80 (below the 0.85 impersonation gate)
  while the same edit against a 7-char brand scored 0.86. The denominator is now
  floored at 7 for single-edit pairs (labels ≥ 4 chars), so deletion- and
  substitution-style typosquats of short brands gate the same as insertion-style
  ones. Multi-edit and short-label behavior is unchanged.
- **A typosquat hosted by the same DNS provider as the seed was attributed
  `owned_by_seed`** (#1040). Cloudflare assigns customers per-zone nameservers under
  `*.ns.cloudflare.com`, so an attacker's zone and the seed's zone can share an
  in-bailiwick NS parent without any common ownership. Both in-bailiwick arms
  (`classifyOwnership` and the tenant-discovery `ns-correlator`) now exclude
  provider customer-pool and shared-tenant NS hosts and fall through to set-overlap
  correlation; branded provider NS keep full in-bailiwick weight.
- **`generate(fix_plan)` printed the engine's internal 9-band grade** (#1052). The
  remediation artifact most likely to be pasted into a client document reported "A"
  for a score of 88 that `scan_domain` reports as "B", because it passed
  `scanResult.score.grade` straight through instead of the 6-band `displayGradeFor()`
  chokepoint every other surface uses. Fourth instance of the #640/#727/#962 family —
  and the first three each extended the SSOT audit by one hand-listed file, which is
  why this one survived all of them. `display-grade-ssot.audit.test.ts` now **globs**
  `src/tools/`, so a new surface is covered the day it is written.
- **`generate(rollout_plan)` reported "already at target" for every quarantine →
  reject rollout** (#1053), in the same payload that said `atTarget: false` with a
  populated `phases[]`. The single `Reject` phase carries the literal duration
  `ongoing`, which the duration sum skips — and a zero sum was treated as the
  at-target sentinel, a state the real at-target branch has already returned for.
  Zero-sum-with-phases now reports `ongoing`; the sentinel is keyed on
  `phases.length === 0`. A spec pins the general invariant: the at-target string can
  never appear while `atTarget` is false.
- **`check_authoritative_dns_infra` read as a transient failure on hostname targets**
  (#1054). The sidecar's raw DNS lane is unprovisioned — it answers any non-root
  hostname with `live_raw_dns_probe_not_configured` and no capability evidence, while
  the root-server-set lane serves real evidence from static hints in the same session.
  The abstention itself was correct (#812 holding); its prose invited a retry that
  cannot succeed. The finding now names the provisioning state and carries
  `unprovisioned` / `probeErrors` metadata. Wording and metadata only — no score,
  status or capability result changed.

## [3.82.0] - 2026-09-18

Adds a seventh SGE control and the fail-soft TypeSafe/Jev client foundation, plus a
round of attribution and brand-discovery correctness fixes. Scoring model stays at
**1.34.0** and `@blackveil/dns-checks` at **1.49.0** (`PARITY_CORPUS_VERSION` in
lockstep), so **bv-web-prod does not need to re-vendor for this release**. No weight,
tier or grade band changed.

### Added

- **A seventh SGE control: full sub-domain coverage** (#996, #1047). Extends
  `sge_quickscan`'s control set beyond the previous six.
- **TypeSafe/Jev foundation** (#1030) — a fail-soft Jev client behind `safeFetch`, with
  a scan-path isolation audit. **Phase 3 is deliberately NOT wired**: the measurement
  said not to, so no scan path calls it. Ships as foundation only.

### Fixed

- **`check_lookalikes` published an empty `ownershipSignals` array on gated findings**
  (#1036). `classifyOwnership()` computed the signals, but `buildOwnershipGateMetadata`
  emitted only verdict/rationale/confidence — so "evaluated, every arm declined" was
  indistinguishable from "never evaluated". `ownershipStrength` and `ownershipSignals`
  now travel on every gated finding.
- **A pooled provider's per-zone nameservers are not distinct infrastructure** (#1036).
  Mirrors #929's uniform-platform rule for the pooled case: a provider that assigns each
  zone its own hostnames from a shared pool makes non-identity the provider's doing, not
  the candidate's. Scoped to exact-label TLD variants; the arm can only ever return
  `unattributed`, never `owned_by_seed`, so the `info` severity ceiling is untouched.
- **An exact NS-set match mixing dedicated and platform hosts was not attributed**
  (#1039, #1046).
- **`discover_brand_domains` kept the graph claim when a tier-1 `signalType` degraded**
  (#1041, #1048) — it now withdraws the claim instead of clearing the ownership gate on
  raw specificity metadata.
- **`check_lookalikes` truncated candidates alphabetically** (#1033), which silently
  favoured early labels; replaced with fair-share round-robin ordering.
- **brand-classification cited a dangling report and rested on a false premise** (#1035).
- **Rule 8's `min_confidence` precondition was undocumented** (#1037, #1043); now
  documented with reachability pinned.
- **The sidecar deploy-drift gate's `spawnSync` calls had no timeout** (#1018).
  `wrangler deployments list`, `git fetch origin main`, `git log`, and `git merge-base
--is-ancestor` in `scripts/ci/sidecar-deploy-drift-check.ts` could hang the deploy
  pipeline forever on a wedged network call or a stuck local process. Added named timeout
  budgets (30s for the network-bound wrangler and fetch calls, 5s for the local git
  log/merge-base calls); a timed-out call now fails closed — `verifyHeadContainsUpstream`
  returns a reason string naming the timeout and `probeSidecar` reports `unverified`,
  never `fresh`.
- **The robots.txt gate no longer re-fetches a host's robots.txt when sibling hosts are
  probed concurrently** (#1018). Each in-flight robots.txt cache entry reserved a
  worst-case ~2 MiB body against the 4 MiB cache cap, so a second host's pending entry
  evicted the first before it was reused: a `check_subdomain_takeover` sweep over several
  A/AAAA-vector hosts fetched every host's robots.txt twice (once for the HTTPS probe,
  again for the HTTP fallback). A pending entry now weighs only its key, and the policy is
  charged at its real size when it settles, still evicting to stay under the 4 MiB cap.
  The robots posture is unchanged (unreachable is fail-open; disallow semantics as
  before).
- **The TypeSafe SDK could overrun a clamped budget via its own retries** (#1031) —
  retries are now disabled.
- **`serverInfo.description` was a hand-typed literal** (#1020); it now derives from the
  tool/category constants.
- **The bv-web-prod promotion dispatch failed dishonestly when its secret was unset**
  (#1044) — it now skips honestly rather than reporting success.
- **CI/build correctness**: `packages/dns-checks` is built before typecheck and test
  (#1021); `typecheck:tests` now asserts `packages/dns-checks/dist` freshness (#1032);
  `scripts/worktree-setup.sh` builds wasm so fresh worktrees pass `wasm-integration`
  (#1042); a `@ts-expect-error` no longer flips the wasm-integration typecheck ratchet
  (#1034); `mcp-dispatch.spec.ts` narrows `JsonRpcPayload` access and clears parked type
  errors (#1022).

### Security

- Bumped the transitive `sharp` devDependency (pulled in by `wrangler`/`miniflare` and `@cloudflare/vitest-pool-workers`) to `>=0.35.4` via a `package.json` `overrides` entry, resolving Dependabot alert #42 (GHSA-g89c-p67h-r497, GHSA-2jg2-4ch7-h545 in libheif). Dev/test-only dependency; no runtime code uses `sharp`.

### Changed

- Dependency bumps: `zod` 4.5.4 → 4.6.5 (#1028), `tldts` 7.4.11 → 7.4.13 (#1027),
  `marked` 18.0.11 → 18.0.13 (#1026), `typescript-eslint` 8.69.0 → 8.70.0 (#1025), the
  cloudflare group (#1023) and the codeql-action group (#1029).

## [3.81.2] - 2026-09-15

Fixes the two issues that 3.81.1 still did not resolve in production (#973, #974). Scoring model **1.34.0** (from 1.33.0) and `@blackveil/dns-checks` **1.49.0** (from 1.48.0, `PARITY_CORPUS_VERSION` in lockstep), so bv-web-prod needs to re-vendor. The one score-bearing change is the #973 fix, which lowers scores only for domains serving the Cloudways edge behind a broken certificate. No weight, tier or grade band changed.

### Fixed

- **`check_subdomain_takeover` still missed the #973 Cloudways reproduction in production on 3.81.1.** On the Cloudflare edge, an HTTPS fetch to an origin with a broken certificate does not reject the way it does locally; the edge returns a synthetic `526` (invalid SSL certificate) or `525` (handshake failed) response. The fingerprint probe treated that page as a completed HTTPS leg, matched nothing, and never ran the plain-HTTP fallback. It now treats a `525`/`526` on the HTTPS leg as a failed leg, so the A/AAAA vector falls back to HTTP and the CNAME vector abstains exactly as it does for a rejected fetch. Scoring model 1.34.0, `@blackveil/dns-checks` 1.49.0.
- **`check_lookalikes` no longer calls a large exact-label TLD cohort `third_party` just because it is hosted on a shared-tenant DNS platform (#974, third reopen).** The live SMB cohort (`ltmcguinness.{com,net,co,io,ai,nz}`) sits on `ns1/ns2.siteground.net`, a `SHARED_NS_APEXES` platform, so step 5d's `seed_label_cohort` corroborator rejected it outright regardless of cohort size, and the whole 6-domain sweep was reported `third_party` with takedown advice. A new `SEED_LABEL_COHORT_SHARED_NS_MIN` (5) now waives the shared-NS exclusion only when the exact-label cohort on the seed's A set — siblings plus the candidate — has 5 or more members; below that size a shared-platform NS set is rejected exactly as before (the #929 guard against an accidental grouping of unrelated platform tenants). The verdict stays `unattributed`, never `owned_by_seed`, whatever the cohort size. No other step-5d rule (exact label, the seed's A, 2+ siblings) changed, and no other `third_party` branch is affected. No scoring change: `check_lookalikes` is not a scored check.

## [3.81.1] - 2026-09-15

Fixes the two issues that 3.81.0 did not resolve in production (#973, #974). Scoring model **1.33.0** (from 1.32.0) and `@blackveil/dns-checks` **1.48.0** (from 1.47.0, `PARITY_CORPUS_VERSION` in lockstep), so bv-web-prod needs to re-vendor. The one score-bearing change is the #973 fix, which lowers scores only for domains that serve the Cloudways unmapped-domain edge. No weight, tier or grade band changed.

### Fixed

- **`check_subdomain_takeover` still missed the live #973 Cloudways reproduction after 3.81.0's A/AAAA-vector fix (#973 reopen).** Two gaps: the shipped Cloudways fingerprint only matched the "not mapped to an application" wording, but some Cloudways edges serve a bare 403 whose ENTIRE body is an `<iframe>` pointing at a separate S3-hosted maintenance page — that wording lives only inside the iframe document, never fetched. Added the iframe `src` marker itself (present verbatim in the origin's own response) as a second fingerprint. Separately, HTTPS to those hosts can fail outright (TLS/connect failure, no response) before the fingerprint probe ever reads a body; the A/AAAA vector now retries over plain HTTP through the same fetch function and timeout budget when the HTTPS leg throws (excluding a TLS-SNI-altname mismatch, which is already its own deprovision signal) — an HTTPS failure followed by an HTTP fingerprint match is a finding, both legs failing stays the existing silent abstention. The CNAME-vector probe (`probeHttpFingerprint`) is unchanged; its targets are known third-party HTTPS-serving platforms, not the bare-A-record case this vector exists for. Scoring model 1.33.0, `@blackveil/dns-checks` 1.48.0.
- **`check_lookalikes` no longer reports an organisation's exact-label TLD cohort as `third_party` with takedown advice (#974, reopened).** The 3.81.0 corroborator (`seed_infrastructure_match`) needs a variant's A set and MX set to both equal the seed's. A live SMB cohort never meets that: its `.com`/`.net`/`.co`/`.io`/`.ai` variants sit on the seed's A address, but on an agency's nameservers and a hosting provider's antispam MX. Two changes fix it. First, a new `generateTldVariants` lane with its own cap generates the exact seed label under `.com`, `.net`, `.org`, `.co`, `.io` and `.ai`, the seed's own ccTLD family (filtered by the Public Suffix List), and `.co.uk`/`.com.au`/`.co.nz`. The motor lane's pairwise TLD swap gave a `.co.nz` seed only `.com`, and never gave a `.com` seed `.co.uk`. Second, a new `seed_label_cohort` signal fires only when the variant's A set equals the seed's non-empty A set, at least two other exact-label variants share its identical A, complete NS and MX sets, and none of those nameservers is a shared-tenant platform. The verdict then becomes `unattributed` (never `owned_by_seed`) with `attributionConfidence: corroborated`. The advice changes to "confirm ownership before blocking or takedown", and severity does not change. A matching A address alone still stays `third_party`, as does a typosquat or a cohort on a shared DNS platform. No scoring change: `check_lookalikes` is not a scored check. The new lane adds up to 14 probes per run (10 for a `.co.nz` seed once duplicates are removed).

## [3.81.0] - 2026-09-15

Scoring model **1.32.0** (from 1.31.0), `@blackveil/dns-checks` **1.47.0** (from 1.46.0, `PARITY_CORPUS_VERSION` in lockstep), so bv-web-prod needs to re-vendor. No category weights, grade bands, tiers, `SEVERITY_PENALTIES` entries, missing-control rules or profile-detection rules change. Two changes are score-bearing: #972 removes false `ssl`/`http_security` findings on blocked probes (scores rise on affected scans), and #973 adds the A/AAAA takeover vector (scores fall on domains matching the Cloudways fingerprint; `scan_domain` samples 2 subdomains, the direct tool sweeps all). Also in this release: the sidecar deploy-drift gate closes four fail-open paths (#981), and a guard test stops a `SCORING_MODEL_VERSION` history number being reused (#984).

### Added

- **`check_lookalikes` now generates adjacent-character-transposition typosquats (#979).** The permutation generator had no rule for swapping two neighbouring characters, so a high-frequency real typo class — `nzpost.co.nz` → `nzpots.co.nz`, `microsoft.com` → `mircosoft.com`, `google.com` → `gogole.com` — was never generated, let alone probed; `nzpots.co.nz` is mail-capable with no web presence and was invisible to every existing rule. Added as its own `generateTranspositions` lane with its own cap, rather than folded into the existing `generateLookalikes` motor-error set: measured against the existing fixture suite, folding it in evicted OTHER already-relied-on candidates (`net-agent.dk`, `debugpoin.com`, `twstco.com`) whenever a seed's raw candidate pool already sat near the 50-item cap, because that cap truncates alphabetically. The dedicated lane avoids that collision entirely. `MAX_PERMUTATIONS` (the existing generator's cap) is unchanged. No scoring, tier, or category change — `check_lookalikes` is not a scored check.

### Fixed

- **`map_registrar_products` and `prioritize_portfolio_leads` no longer print the internal 9-band grade beside a 6-band scale elsewhere in the same report (#962).** Both tools threaded `scanResult.score.grade` — the internal `scoreToGrade` scale — straight into their reports, so a domain at 86 (9-band `B+`) could read `B+` on its own score line while `prioritize_portfolio_leads`' portfolio rollup, computed separately via `nistScoreToGrade`, showed the customer-facing `B` for the same scan. Same defect class as `analyze_drift` (#727): both call sites now route the grade through `displayGradeFor`, so an ungraded scan still renders "not measured" rather than a fabricated letter, and a graded one shows the same 6-band letter everywhere.
- **`discover_subdomains` no longer reports a public-suffix apex as `sourceUnavailable` while crt.sh is up and answering (#1004).** A public-suffix apex — an ICANN eTLD such as `govt.nz`, `co.nz` — is refused by CertSpotter categorically and deterministically with `not_allowed_by_plan` (the label #1003 fixed), yet the ladder still reserved `CERTSPOTTER_TIMEOUT_MS` (14s) of the 24s synchronous budget for it, leaving crt.sh only 8s. A measured warm crt.sh query for `govt.nz` took ~8.3s and missed its own slot, producing a false outage while crt.sh was in fact healthy. `queryDirectSources` now detects a public-suffix apex via a new ICANN-only predicate, `isPublicSuffixApex` (`src/lib/public-suffix.ts`, deliberately NOT `getRegistrableDomain`, which also returns null for a private-suffix apex like `github.io` that CertSpotter accepts), skips the CertSpotter fetch entirely for that input class, and gives crt.sh the whole budget minus `CT_FAILOVER_HEADROOM_MS` (22s). The skipped source is still recorded in `coverage` as `provider_restricted` — the reason, not a bare "not consulted" or a generic failure — so the response still says why one source is absent. Every other apex keeps the existing ladder and timeouts unchanged.
- **`check_subdomain_takeover` now models the A/AAAA-record takeover vector, not just dangling CNAMEs (#973).** A host with NO CNAME whose A/AAAA record points at shared PaaS that has not claimed the hostname was invisible to the check, which reported "No dangling CNAME records found" at 100/100 even when the provider's own response said the domain was unmapped. The HTTP-body fingerprint probe now also runs for A/AAAA-only hosts among the same already-enumerated subdomain sweep (no new enumeration, same per-check fetch budget), matched against a new verbatim Cloudways "not mapped to an application" fingerprint. A confirmed match scores `high`, the same severity as an equivalent CNAME-vector fingerprint match. The all-clear info finding's detail no longer reads as "no takeover exposure" — it now states which vectors were checked (CNAME dangling-target sweep against a known third-party service list, plus the A/AAAA Cloudways fingerprint). This is a new detection on domains matching the Cloudways fingerprint. Scoring model 1.32.0, `@blackveil/dns-checks` 1.47.0.
- **An unfingerprinted UA/TLS-based block on the `ssl` and `http_security` checks no longer publishes false "No HSTS header", "No HTTP to HTTPS redirect", or "No `<header>`" findings (#972).** A non-Cloudflare origin that answers the scanner's probe with a 401/403/429/202 block (no vendor body signature to fingerprint) previously fell through to the "real page" branch on both the `https://` (HSTS) and `http://` (redirect) legs of `ssl`, so the block page's empty header set and non-redirect status were read as the site's own answer — reported live as six false "header missing" findings, one a confident `high`, on an origin whose real headers (HSTS at `preload` included) are all present. Both legs now route 401/403/429/202 (plus the pre-existing 5xx/no-content lanes) to the same unmeasured/`checkStatus: 'error'` abstention, never `missingControl` — a blocked probe never reached the origin, so it must not be scored as absence. A first repair claimed `http_security`'s own 401/403/"other 4xx" abstention (issue #638) already covered this check's half of the shape; it did not — a 202 satisfies `response.ok`, so it still fell through to full header analysis on both the direct HEAD probe and the 403-then-GET fallback, publishing a full false "No `<header>`" slate at score 45 with `checkStatus` undefined. `check_http_security` now shares the same blocked-probe predicate and routes a 2xx-shaped block (202) to the identical unmeasured abstention as the `ssl` fix, before header analysis ever runs.
- **`batch_scan` no longer drops categories because their DNS queries were waiting in line (#952).** A batch runs its scans through one shared 5-slot DNS pool, and each check's 8s timer kept running while its queries waited for a slot. Measured with the real scanner against simulated DNS at 150ms per query: three domains scanned one at a time measured all 19 categories each, but the same three in one batch lost 2 to 4 categories per domain to `checkStatus: 'timeout'`. Those categories were then left out of the score. A check's timer now stops counting while the shared pool has callers waiting. The same 150ms batch measures all 19 categories per domain, and the number of DNS queries is unchanged. The pool was not made wider because Cloudflare Workers lets one invocation wait on only 6 connections at a time, so more slots would not add real parallelism. The 15s scan limit and the batch budget still apply. At 300ms per query a batch still runs out of time, and those checks are still reported as timed out in `checkStatuses` and `inconclusiveCategories`. The timer extension is withheld from `ssl` and `http_security`, the two checks that never wait on the DNS pool — an earlier version of this fix applied it to every category regardless, which let a raw-fetch check's own timeout go unenforced whenever an unrelated check queued on the pool, on single scans too.
- **The OAuth rate limiter no longer 429s a caller whose window expired in flight (#985).** `consumeOAuthRateLimit` aligns its window on the caller's clock, but the coordinator judges it: `handleReserveBudget` refuses outright when `expiresAt <= now`. A request computing its window a few milliseconds before a 60-second boundary therefore arrived with a window that had already ended, and the refusal reached the endpoint as `exceeded: true` with no `unavailable` — a 429 telling a caller who had spent NOTHING that it had made too many requests. Reproduced against a principal on its first request. This is a live defect on every OAuth endpoint behind the limiter, and it is also the second flake mode behind the `test/oauth/token.spec.ts` failures: the assertion that failed on CI sat inside a loop that already used a unique address, so per-test bucket isolation could never have fixed it. The limiter now makes ONE bounded retry with the window recomputed from the current clock, so the reservation is charged to the window the request actually landed in. The retry is not a way around the limit — a caller inside one live window still gets exactly `limit` admissions, which is pinned by its own test. No limit, window length, key or cache changed.
- **The dns-checks release workflow can pack again (`scripts/ci/dns-checks-prepack.ts`).** The prepack lifecycle script wrote its "Stamped dist/BUILD_INFO.json" line to **stdout**, which is the same stream `npm pack --json` uses for its payload, so the release workflow's `jq` parse died with `Invalid numeric literal` and the run failed at the pack step with every gate before it green. Found on the first use of that workflow since 1.0.0, while promoting 1.46.0 to bv-web-prod. The message moves to stderr, where a progress diagnostic belongs, and the workflow no longer parses stdout at all — it derives the deterministic tarball name from the version input and asserts the file exists, so a future lifecycle script cannot break the release the same way.
- **`check_lookalikes` no longer calls a brand variant on the seed's own web and mail hosts a third party (#974, third recurrence of #263/#864).** Ownership was classified before the A/MX probe ran, so a variant on different nameservers was reported `third_party` ("its own nameservers … no ownership signal links it") even when it resolved to the seed's exact A set and published the seed's exact MX set — an SMB's defensive cohort hosted by its web agency — and the threat finding advised gateway-blocking and a takedown of the customer's own domain. The A/MX probe now runs first, and a candidate whose A set AND real MX set are each identical to the seed's is `unattributed` (signal `seed_infrastructure_match`) with advice to confirm ownership before blocking or takedown. Neither leg alone changes anything (a shared web IP or a multi-tenant mail provider is what an unrelated tenant looks like), and the match never earns `owned_by_seed`: both records are candidate-published and copyable, so the threat observation and its severity are unchanged. Separately, `attributionConfidence` now reports `single_signal` instead of `corroborated` for a non-owned verdict no second signal agrees with. One extra seed A query per run. No score, weight or severity changes.
- **`check_lookalikes` no longer misreports an enterprise seed's own defensive registration on an enterprise-gated nameserver platform (#949, follow-up to #947).** Those platforms (a corporate brand-protection registrar's apexes, MarkMonitor, `digital.govt.nz`, UltraDNS) are deliberately kept out of `SHARED_NS_APEXES` so a complete NS-set match there stays real ownership evidence — but `isBrandHeldRegistration()`'s registrar-ID corroborator failed closed whenever RDAP published no IANA registrar ID on either side, which is routine for `.uk` / `.nz` / `.dk` ccTLD registries. Such a candidate could surface an uncapped threat finding and wording that says it is "registered to a different organisation", about the customer's own name. A new `ENTERPRISE_GATED_NS_APEXES` set now lets an identical, COMPLETE NS set on one of those platforms stand in for the registrar-ID leg — a squatter cannot self-serve onto them either — while a partial overlap or a self-service platform still cannot. The verdict computed by `classifyOwnership()` is unchanged (Ruling A / #937: only what the seed's own nameservers publish can move it); only the report's wording and the brand-held corroboration are affected.

## [3.80.0] - 2026-09-15

Scoring model **1.31.0** (from 1.29.0), `@blackveil/dns-checks` **1.46.0** (from 1.44.0, `PARITY_CORPUS_VERSION` in lockstep) — bv-web-prod re-vendor required (it pins 1.36.0 today). No category weights, grade bands, tiers, `SEVERITY_PENALTIES` entries, missing-control rules or profile-detection rules change in this block.

**Two changes ARE score-bearing, and they move in OPPOSITE directions**, each with its own entry below:

| change                                                     | dns-checks | scoring model | direction                                                        | population                                                    |
| ---------------------------------------------------------- | ---------- | ------------- | ---------------------------------------------------------------- | ------------------------------------------------------------- |
| `check_subdomain_takeover` thrown-target abstention (#983) | 1.45.0     | 1.30.0        | **UPWARD** — a scored `high` becomes an `info` abstention        | scans that hit the thrown-target path                         |
| `check_ns` wildcard canary AAAA gate (#1008)               | 1.46.0     | 1.31.0        | **DOWNWARD** — a wildcard that was never looked for is now found | vanishingly small: an AAAA-only wildcard behind a DNAME chain |

Neither is a new detection family. The takeover change reclassifies an existing finding that was never evidence; the nameserver change makes an existing detection reachable on one answer shape it had silently excluded. The remaining three entries are correctness fixes with no scoring effect.

### Fixed

- **`discover_subdomains` reports a CT provider restriction without retry guidance (#1003).** A CT source answering HTTP 403 was classified `http_error`, so the total-failure banner told the caller the source "returned an upstream error, which may be transient — a retry is worthwhile" about a refusal identical on every retry. `CtSourceOutcome` gains two members told apart by EVIDENCE rather than by remediation, since neither is retryable as issued: `provider_restricted` when the provider declares the restriction itself through a recognized code in its own error body, read under a 4 KiB cap and code only; and `access_denied` for a 403 whose body declares nothing recognizable, where the refusal is measured but the reason is not, so none is claimed. Guidance states each case without repeating a word of the upstream body and without ruling out another access level or source, neither of which was measured. 5xx keeps its retry advice, 429 its back-off, and timeout its deterministic wording. Control flow is untouched: a refused source still fails over to the next, and a failure still never becomes a successful zero.
- **The `check_ns` wildcard canary stops skipping its AAAA probe on an A answer it could not classify (#1008; scoring model 1.30.0 → 1.31.0, `@blackveil/dns-checks` 1.45.0 → 1.46.0, `PARITY_CORPUS_VERSION` in lockstep).** **SCORE-BEARING, DOWNWARD**, on a vanishingly small population. The probe was gated on `aAnswers.length === 0`, which conflates "nothing came back" with "nothing came back that this check reads". A DNAME chain produces the second shape — an answer holding records that are neither A nor CNAME — so `wildcardFamily` stayed null **and** the AAAA query was never spent, leaving an AAAA-only wildcard behind such a zone unlooked-for with nothing in the result saying so. The gate now tests classification rather than length, matching `probeNameserverReachable`, whose own A-then-AAAA fallthrough was always written that way. This is a previously-unreachable case of an EXISTING detection, not a new family: the finding, its `medium` severity and its `wildcardFamily: 'aaaa'` metadata are identical to what #942 already emitted for an empty A answer, and only the set of zones reaching it grows. The shape is narrow because RFC 6672 has the responder synthesize a CNAME beside the DNAME, which the CNAME branch already catches; the gap is the responder that omits it. Subrequest cost is unchanged for every zone previously probed and +1 only for the DNAME shape that previously got no second probe at all.
- **`test/oauth/token.spec.ts` no longer shares one rate-limit bucket across unrelated tests (#985).** Every OAuth endpoint this spec exercises is rate limited per client IP, and a request without `cf-connecting-ip` falls back to a single shared bucket — `unknown` for the token and consent limiters, `0.0.0.0` for register. The file requested nine authorization codes against a consent limiter that admits five per fifteen minutes and registered thirteen clients against a ten-per-minute limiter, so only the per-test KV and coordinator reset kept it green; any incompleteness there surfaced as a 429 asserted inside a test about something else, on a REQUIRED gate. The three request helpers now mint a unique documentation-range address per call, and the two tests that are about bucket sharing opt into the shared bucket explicitly through a new raw poster. No production limit, window or key changed.
- **`check_subdomain_takeover` abstains when a CNAME TARGET query throws, instead of scoring it (#983; scoring model 1.29.0 → 1.30.0, `@blackveil/dns-checks` 1.44.0 → 1.45.0, `PARITY_CORPUS_VERSION` in lockstep).** **SCORE-BEARING, UPWARD ONLY**, and only on scans that hit the thrown-target path. The inner catch emitted a `high` "CNAME resolution failed" whose only evidence token is `cname_target_resolution_error` — a thrown query, the same transport-failure class #948 already abstains for one level up. Knowing a subdomain points at a takeover-prone service is not knowing whether that service still holds the name, and the target's own resolution is the sole discriminator between a dangling record and a healthy one. Because `subdomain_takeover` is in `PROFILE_CRITICAL_CATEGORIES` for all six profiles, a resolver blip on a single A query took a critical category down on evidence that was never collected. The finding is now `info` (−25 → 0) carrying `inconclusive: true` + `errorKind: 'dns_error'`, and deliberately NOT `missingControl`. Title and evidence token are unchanged, so `parseTakeoverTarget` still recovers the FQDN; that consumer skips `info` findings, which is the intended behaviour. The subdomain also joins the #948 unmeasured set, so a sweep in which every probe failed this way routes to the `checkStatus: 'error'` abstention (category excluded, `partial: true`, not cached) rather than returning a verdict — and when other probes did answer, the clean "No dangling CNAME records found" verdict still stands, carrying `subdomainsUnmeasured` so the scope of the claim stays auditable. No weight, tier, grade band, `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
- **`rdap_lookup` stops caching four more transient conditions as deterministic answers (#982, the #943 follow-up).** The `rdap_lookup` registry entry caches on `!result.partial` with a 3600s TTL, so each of these pinned a flake for an hour as though it were the registry's answer. (1) **Every RDAP 5xx is transient, not just 503/504** — a 500, a 502, or the Cloudflare 52x/530 family that .co registries really return is an origin error and never a statement about the domain. A new `isTransientRdapHttpReason` parses the status out of the token under an anchored pattern, so 4xx stays deterministic and this remains an exact numeric decision rather than a prefix match. (2) **The opaque `whois_error` is transient** — the shim emits it with no `failureReason` for a past deadline, a non-2xx, an over-cap body and any throw including the budget abort, and nothing deterministic reaches it. This also resolves a straight contradiction with `src/lib/registrar-retry.ts`, which has always classified the token as retryable. (3) **A transient WHOIS failure is no longer relabelled `redacted`** — the RDAP-success-but-no-registrar-entity path rewrote every `lookup_failed` to the deterministic verdict "withheld by registry", dropping the reason so the caching chokepoint could not see the flake and making the `whois_timeout` token inert on that branch. Only a deterministic WHOIS non-answer now supports the redaction reading. (4) **An IANA bootstrap transport failure is reported as a failed lookup** — an unread bootstrap registry and a TLD genuinely absent from it both produced an empty map, so a network flake became the claim "No RDAP server found for TLD" for any TLD outside the hardcoded fallbacks. `resolveRdapServer` now reports whether the registry was actually read, and the unread case emits a lookup-failed finding carrying the new `rdap_bootstrap_error` reason. No cache key or TTL changed, and every definitive answer still caches exactly as before.

## [3.79.0] - 2026-09-14

Scoring model 1.29.0, `@blackveil/dns-checks` **1.44.0** (`PARITY_CORPUS_VERSION` in lockstep) — bv-web-prod re-vendor required (it pins 1.36.0 today). No category weights or grade bands change, and no `SEVERITY_PENALTIES` entry moves. **Two changes in this block ARE score-bearing**, each with its own entry below: dns-checks **1.38.0** (#971, scoring model 1.26.0 — DMARC partial enforcement) and dns-checks **1.43.0** (#989 — the SPF `all`-term extraction reaching the finding path). One finding's assigned severity does move (DMARC quarantine `low` → `medium`, #971); the penalty table it indexes does not.

⚠️ **`sge_quickscan` is new in this release and is NOT score-bearing** — it answers a compliance question and never contributes to `overall`/`grade`. ⚠️ **A DNS-only SGE verdict can never read `compliant`**: SMTP transport TLS is one of the six controls and this scanner never opens an SMTP session, so `indeterminate` is the ceiling unless a caller supplies a transport observation.

Per-version map of this block, read first-parent off `packages/dns-checks/package.json` (`git log --first-parent --format=%h -- packages/dns-checks`, then `git show <commit>:packages/dns-checks/package.json` and `git show <commit>:src/lib/scoring-version.ts`). ⚠️ Three of these were AUTHORED at one version and renumbered by a final commit on their own branch immediately before merge, so reading a branch commit is off by one — only the first-parent reading is correct:

| dns-checks | PR                | scoring model at that commit | score-bearing?                                        |
| ---------- | ----------------- | ---------------------------- | ----------------------------------------------------- |
| 1.38.0     | #971              | 1.26.0                       | **YES — downward, mail profiles**                     |
| 1.39.0     | #948 (merge #956) | 1.27.0                       | yes — newly EXCLUDES two previously-scored categories |
| 1.40.0     | #942 (merge #958) | 1.28.0                       | yes — `check_ns` half, on an UNMEASURED population    |
| 1.41.0     | #944 (merge #959) | 1.29.0                       | score-neutral by construction                         |
| 1.42.0     | #987              | 1.29.0 (unchanged)           | score-neutral                                         |
| 1.43.0     | #988 (merge #989) | 1.29.0 (unchanged)           | **YES — both directions**                             |
| (1.43.0)   | #990              | 1.29.0 (unchanged)           | score-neutral; no version bump, rides 1.43.0          |

### Changed

- **DMARC partial enforcement is now a real gradient and gates the top letter (scoring model 1.25.0 → 1.26.0; `@blackveil/dns-checks` 1.37.0 → 1.38.0, `PARITY_CORPUS_VERSION` 1.38.0).** **SCORE-BEARING, DOWNWARD ONLY.** Measured on the 1.25.0 package (`mail_enabled`, every other check perfect): absent 64 · `p=none` 64 · `p=quarantine` **100** · `p=reject` **100** · reject+strict 100 — quarantine and reject were score-IDENTICAL, so the model offered no gradient toward the end state that NZ SGE (Oct 2026), US BOD 18-01 and BSI TR-03182 all name: `p=reject`. Two coupled changes, both declared **STRUCTURALLY** (`metadata.partialEnforcement: true`, consumed by the new `findingsIndicatePartialEnforcement()`; there is deliberately NO prose-inference leg — the 2026-08-20 subject-data incident, where a scanned domain's own name supplied the substring "missing" and zeroed a category, is why a second prose gate was not added):
  1. **A gradient at the category level.** `DMARC policy set to quarantine` moves severity `low` → `medium`, i.e. −5 → −15, because `SEVERITY_PENALTIES` is `{ critical: 40, high: 25, medium: 15, low: 5, info: 0 }` (`packages/dns-checks/src/types.ts:307`) and no entry in that table changed. `DMARC not applied to all emails` (`pct<100`) keeps `medium` and gains the same declaration. Finding TITLES are unchanged, because `assess_spoofability`, `generate_rollout_plan` and the maturity staging match on them.
  2. **A reject-only gate on the TOP letter.** The generic engine caps the overall at a new `thresholds.partialEnforcementCeiling` — committed value **94** (`packages/dns-checks/src/scoring/config.ts:202`) — for any partially-enforced category that is non-transient and is not already a critical gap (`packages/dns-checks/src/scoring/generic.ts:314-325`; missing beats partial, and a transient check cannot prove partiality). 94 is the top of NIST display **A**, since `NIST_GRADE_THRESHOLDS.A_PLUS = 95` (`packages/dns-checks/src/scoring/engine.ts:151-157`) — so **partial enforcement can never print A+**.

  **Predicting the movement without reading the diff.** Ladder re-measured on the BUILT package (`mail_enabled`, every other check perfect), as `dmarc` category score → overall, NIST display letter:

  | DMARC posture                 | before (1.37.0) | after (1.38.0)          |
  | ----------------------------- | --------------- | ----------------------- |
  | absent                        | 0 → 64 D        | 0 → 64 D (unchanged)    |
  | `p=none`                      | 0 → 64 D        | 0 → 64 D (unchanged)    |
  | `p=quarantine; pct=50`        | 60 → 97 A+      | 60 → **94 A**           |
  | `p=quarantine`                | 85 → 100 A+     | **75** → **94 A**       |
  | `p=reject; pct=50`            | 70 → 97 A+      | 70 → **94 A**           |
  | `p=reject`                    | 85 → 100 A+     | 85 → 100 A+ (unchanged) |
  | `p=reject` + strict alignment | 95 → 100 A+     | 95 → 100 A+ (unchanged) |

  Ordering is preserved, and quarantine is deliberately **NOT** a missing control: absent/`none` (64, D) < partial enforcement (≤94, A) < full `reject` (100, A+).

  **Confined to mail profiles — and here is WHY.** The ceiling loop iterates `input.criticalCategories` (`generic.ts:318`), and `PROFILE_CRITICAL_CATEGORIES` (`packages/dns-checks/src/scoring/profiles.ts:258-265`) lists `dmarc` in exactly two of the six profiles: `mail_enabled` and `enterprise_mail`. In `web_only`, `non_mail`, `minimal` and `authoritative_dns_infra` the CEILING cannot arm at all — by construction, not by a flag. ⚠️ The **severity step is profile-independent**: a `p=quarantine` domain in `web_only` / `non_mail` moves 99 → 98 on an otherwise-perfect roster (dmarc weight 3 there) and `minimal` 99 → 99, so a non-mail quarantine domain sitting exactly on a NIST band boundary can still drop a letter.

  **Population.** 5.5% of a 1,953-domain GSI sample (**107 domains**) sit at `p=quarantine`, against 120 at `p=reject`. The **`p=reject`-with-`pct<100` share is UNMEASURED on our corpus** — the only figure to hand is third-party (DMARCeye Q1 2026: ~6% of enforcing domains use a staged `pct`) and is not our measurement. A subdomain inheriting `sp=quarantine` also takes the ceiling: the effective policy is what scores, and that parity fixture moves 75 → 65.

  The engine's INTERNAL 9-band `grade` still reads A+ at 94 (`grades.aPlus = 92`, `config.ts:206`) — it is the customer-visible NIST letter, via the single `displayGradeFor` chokepoint, that moves. The operator's original "cannot pass D without `p=reject`" cap was adjudicated AGAINST: it would flatten quarantine into the no-record bucket. `ScanScore` gains optional `criticalGaps` / `partialEnforcementGaps` (additive) so a consumer can read WHICH ceiling capped a score, and `explain_finding` gains a `DMARC_POLICY_QUARANTINE` detail signature so the reworded finding resolves to its own narrative. No weight, tier, grade band, `SEVERITY_PENALTIES` entry or profile-detection rule changed. Full rationale: the 1.26.0 history entry in `src/lib/scoring-version.ts`. (#971)

- **`blackveil_dns_action` retired from `STRUCTURED_COMMENT_LEGACY_CLIENTS`.** blackveil-dns-action v1.4.0 (2026-09-10) negotiates protocol `2025-06-18`, sends the `MCP-Protocol-Version` header and reads the MCP-standard `structuredContent` field first, so the ~20 KB `<!-- STRUCTURED_RESULT … -->` comment it was allowlisted to receive is now dropped for it like any other modern client. Older action versions (`<= 1.3.0`) negotiate `2025-03-26` and send no version header, so the existing protocol gate in `stripRedundantStructuredComment()` still serves them the comment — no compatibility window needed. The allowlist set stays (empty) as the mechanism for any future comment-only client. Not score-affecting.

### Fixed

- **`scan_domain` post-processing silently dropped `controlPresent`, `recordPresent` and `metadata`, erasing the structured signals 1.42.0 and 1.44.0 exist to provide.** **SCORE-NEUTRAL — measured**: `recordPresent` and result-`metadata` are read only by the SGE evaluator (verdict, no score), and while `controlPresent` IS read by `detectDomainContext`, its four profile-deciding categories are unreachable or unchanged on every rebuild path here — pinned by a test that runs its NEGATIVE control first, so the invariance is not vacuous. `buildCheckResult` takes five parameters; nine call sites passed two, so every post-processing rebuild returned a result stripped of the observations the checks had made. **The failure was invisible to 1,201 package tests and 9,500 root tests**, because the fixtures construct results directly and never traverse post-processing — the defect only appears through the real dispatch path (#994, found by a live `POST /mcp` probe; the regression test entering at `handleToolsCall` is #995). Measured end to end on `health.govt.nz`, same instance, only this file differing: **3 satisfied / 0 / 3 not measured → 5 / 0 / 1**, matching what the package's own contract test asserts; `spfAllQualifier()` `undefined → -all` and `mtaStsPolicyMode()` `undefined → enforce`. It also removes an affirmative FALSE causal claim — the MTA-STS control reported _"its policy file could not be fetched or parsed"_ about a policy that had been fetched and parsed as `mode: enforce`; nothing had observed the failure it asserted. All rebuilds now route through one chokepoint that forwards all three signals, pinned by an audit so a future two-argument call cannot reintroduce the drop; `passed` and `score` are still recomputed, being outputs rather than observations. One deliberate exception is documented at its call site: the CDN-attribution rebuild keeps its `score`/`passed` overrides, because a heuristic attribution must not re-derive the category score. ⚠️ One non-score consequence is disclosed: `'MTA-STS present'` / `'DKIM present'` / `'BIMI present'` now appear in scan report TEXT on domains where they previously did not. (#998)
- **The MCP `initialize` handshake advertised the BUSL-1.1 product under the wrong licence class**, contradicting the repo's own `LICENSE`. `serverInfo` is the first string every AI client reads, so an agent quoting it repeated the claim downstream. The house term is **source-available**; the brand-voice rule forbids the permissive-licence phrasing this string used. Corrected at the handshake and on the public landing page. A repo-wide audit (`test/audits/busl-positioning-sweep.audit.test.ts`) now sweeps every tracked file via `git ls-files` — no allowlist, since an allowlist cannot see a surface nobody remembered to add — so the phrasing cannot reappear in a doc, tool description or manifest. ⚠️ The sweep matches PROSE, not just code: a changelog entry or comment that QUOTES the banned phrase while describing this very fix trips it. Describe the phrasing; do not reproduce it. (#986)
- **The SPF `all` qualifier was read by an unanchored substring scan on the FINDING path, so an ordinary hostname could set — or suppress — a scored finding (`@blackveil/dns-checks` 1.42.0 → 1.43.0, `PARITY_CORPUS_VERSION` 1.43.0; scoring model **unchanged** at 1.29.0).** **SCORE-BEARING, IN BOTH DIRECTIONS.** `check_spf` derived the terminal disposition from `spf.match(/[+?~-]all/i)` — a first-match scan over the whole record — so any `include:` hostname containing the text won it, and `send-all.`, `mail-all.` and `smtp-all.` are ordinary names. #987 had already replaced that scan for its new `metadata.spfAll` signal but deliberately left the finding path alone to keep that PR score-neutral; this is the other half (filed as #988). A bare `all` also matched nothing, although RFC 7208 §4.6.2 gives an unqualified mechanism the implicit `+` — the MOST permissive disposition — so it fell through to the `medium` "No 'all' mechanism" finding instead of the `critical` permissive one. The #987 term split (RFC 7208 §4.6.1: whitespace-separated terms, first whole term matching `^[+?~-]?all$`; `all` always matches per §5.1, so a later term is never reached) is hoisted to drive the finding branches AND `metadata.spfAll` from **one** expression — no second parser — so the two can no longer diverge. Measured with `checkSPF` directly, before → after, no DMARC record present (`spf` category score):

  | record                                    | before | after | delta                                                                |
  | ----------------------------------------- | ------ | ----- | -------------------------------------------------------------------- |
  | `include:send-all.example.net ~all`       | 100    | 95    | + `low` "SPF soft fail (~all)"                                       |
  | `include:send+all.example.net -all`       | 60     | 100   | − `critical` "Permissive SPF: +all"                                  |
  | `include:_spf.example.net all`            | 85     | 60    | − `medium` "No 'all' mechanism", + `critical` "Permissive SPF: +all" |
  | `include:send-all.example.net +all exp=…` | 100    | 60    | + `critical` "Permissive SPF: +all"                                  |
  | `include:send-all.example.net`            | 100    | 85    | + `medium` "No 'all' mechanism"                                      |
  | `~all -all`                               | 95     | 95    | unchanged — first term wins                                          |
  | `include:_spf.example.net -all`           | 100    | 100   | unchanged (control)                                                  |
  | `include:_spf.example.net ~all`           | 95     | 95    | unchanged (control)                                                  |
  | `+all`                                    | 60     | 60    | unchanged (control)                                                  |

  Only records matching one of those shapes move; a record whose hostnames contain no `all` substring and whose terminal mechanism carries an explicit qualifier is byte-for-byte unaffected, and the scoring contract and parity fixtures pass UNEDITED. **The real-world prevalence of the affected record shapes is UNMEASURED** — no corpus sweep was run for this change. `SCORING_MODEL_VERSION` stays 1.29.0: the scoring model did not move, the extraction feeding it did. `src/tools/assess-spoofability.ts` matches on those finding titles (`Permissive SPF:`, `SPF soft fail`, `No 'all' mechanism`) to derive its SPF disposition, so it inherits the corrected verdicts without being edited. (#988, PR #989)

- **`check_mx` mislabelled a loopback MX, and `map_supply_chain` sold it as a mail provider (model 1.29.0, dns-checks 1.41.0).** An MX of `0 localhost.` was treated as a live mail exchange: `check_mx` reported it as a generic `medium` "Dangling MX record" (which only fires at all because Cloudflare and Google both NXDOMAIN `localhost` — RFC 6761 permits a resolver to answer it, and on such a resolver the domain scored 95 with no finding), and `map_supply_chain` rendered a `trustLevel: critical` `localhost` **email-receiving provider row**. Loopback exchanges (`localhost`, `localhost.localdomain`, `*.localhost`, 127.0.0.0/8, `::1`) now emit ONE `medium` "MX points at localhost" naming the RFC 7505 `0 .` form, and are dropped from supply-chain provider rows in favour of a `low` `loopback_mx` signal. **Score-neutral on the measured population by construction:** loopback records are excluded from the IP-target and dangling-MX passes, so the new finding _replaces_ the `medium` those would have emitted rather than stacking (measured counterfactual: 80 shipped, 65 if it stacked, 50 with a third `medium` — `mx` has no severity cap). Deliberately **not** classified as an RFC 7505 null MX: `isNullMxRecord` stays RFC-7505-only, `controlPresent` stays `true`, and `scan_domain`'s non-mail downgrade does not fire, so nothing flips to non-mail wording or severities. Measured exposure: **0 of 992** of a stratified Tranco-1000 corpus and **15 of 29,385 (0.051%)** of a 29,780-domain sample — all fifteen the identical string `0 localhost.`, i.e. an operator reaching for RFC 7505 and missing, which is why the honest output is a finding that says so rather than a silent reclassification. ⚠️ The matcher is loopback-only, never "unroutable": 22 domains in that sample published Microsoft 365 `msNNNNNNNN.msv1.invalid` verification pseudo-MX on healthy tenants, and an unroutable matcher would penalise ordinary M365 customers. (Closes #944)
- **The wildcard canary was blind to two real wildcard shapes (model 1.28.0, dns-checks 1.40.0).** Both canaries queried A only, and the DoH record layer filters answers to the requested type — so a zone whose wildcard is AAAA-only, and (for `check_ns`) a `*.zone CNAME <dangling>` alias whose A answer carries only the CNAME, both read as "no wildcard". Downstream, `check_zone_hygiene`'s A-only sensitive-subdomain sweep then earned the clean **"No sensitive subdomains resolve publicly"** verdict for names that do resolve. `check_ns` now reads RAW answers: the one A query it already issues also settles the CNAME shape at zero extra cost, and a second AAAA query is spent ONLY when that answer came back completely empty (serial and conditional — +1 subrequest on zones with no A wildcard, none on a wildcard zone; `ns` is not a parallelism candidate). `rawQueryDNS` stays optional, so a consumer that omits it keeps the historical A-only path verbatim. ⚠️ The `check_ns` half **moves scores on an unmeasured population**: a newly-detected wildcard is the existing `medium` at its existing −15, so `ns` goes 100 → 85 and the clean "Nameservers properly configured" finding is suppressed. Prevalence is unmeasured precisely because the defect made those zones indistinguishable from wildcard-free ones. The `check_zone_hygiene` half is **score-neutral**: an AAAA-only wildcard yields a distinct `detected_ipv6` outcome that emits one `info` note (0 penalty) and withholds the clean verdict, while every IPv4 hit stays real evidence with its scored `medium` and its place in the "Excessive exposure" count — deliberately not routed through the abstention lane, since the A sweep genuinely ran. The status is distinct rather than a flag on `detected` so `isWildcardSynthetic` can never compare IPv4 hits against v6 addresses and silently fold a real finding away. (Closes #942) The AAAA canary carries its own catch: it can only UPGRADE the verdict to an IPv6 wildcard, never withdraw the measurement the A canary already made, so a single flaked AAAA query on a domain with no IPv4 wildcard no longer abstains the whole check.
- **`rdap_lookup` no longer caches an RDAP transient for an hour as if it were a deterministic answer** (#943). The tool's registry entry caches every non-`partial` result for 3600s, and the #931 chokepoint only stamped `partial` for WHOIS-side transients — so an RDAP fetch error, a retryable RDAP HTTP status (429/503/504), or the tool's own 24s `RDAP_LOOKUP_SYNC_BUDGET_MS` expiring (`caller_aborted`) was pinned for an hour, publishing our timeout as the registry's answer. Those reasons now join the transient set; deterministic reasons (including `rdap_http_404` and the WHOIS deterministic set) keep today's caching, and a result that WHOIS rescued stays cacheable because the reconcile step drops the RDAP reason whenever WHOIS answered. No scoring-model change; `rdap_lookup` is `scanIncluded: false`.
- **`check_subdomain_takeover` and `check_dkim` scored a probe that never ran (model 1.27.0, dns-checks 1.39.0).** Scan post-processing now preserves that abstention instead of re-deriving it away: the six finding-reshaping adjustments rebuild a result with `buildCheckResult`, which recomputes `passed`/`score` from findings alone and carries neither `checkStatus` nor `partial` — and an abstention's findings are all `info`, so a no-MX or SPF `-all` domain whose DKIM queries all threw came back `score: 100, passed: true` one stage after the check correctly abstained. Both swallowed a thrown DNS query and returned a COMPLETED result — no `checkStatus`, no `partial` — carrying a confident verdict for a measurement that never happened, so the engine could not exclude the category, `scan_domain`'s transient-zero retry could not fire, and the false verdict was written to the 5-minute per-check cache. `check_subdomain_takeover`'s outer CNAME catch turned a resolver outage into `"No dangling CNAME records found"` at score 100, `passed: true`, cached — a clean bill of health from the one check whose entire purpose is catching an absence. `check_dkim`'s selector catch turned every one of 41 selector probes into "absent", emitting `"No DKIM records found"` at `high` (score 50) — and DKIM is a core-tier category (weight 10 in `mail_enabled`), so a resolver blip cost a correctly-configured domain up to −25 there. Both now return `buildNotAssessedResult(..., 'error')` — score 0, `passed: false`, `partial: true`, `checkStatus: 'error'` — so the category is renormalised out of the weighted score and shown n/a rather than penalised or passed. The abstention findings are `info`, carry `inconclusive` + `errorKind: 'dns_error'`, and deliberately never `missingControl` (#638). ⚠️ The rule is ZERO-answered, not a ratio: a PARTIAL failure still emits the existing verdict at its existing severity and score and merely narrows its metadata to what answered (`selectorsChecked` becomes the answered selectors, plus a new `selectorsUnmeasured`; the clean takeover verdict gains `subdomainsUnmeasured`), and a DKIM key found in any selector still returns a completed result no matter how many siblings failed — positive evidence is monotone. A domain whose probes answer is byte-identical to before. `scanSubdomainForTakeover` keeps its exported signature (bv-web-prod vendors this package as a tarball); the new failure signal rides on an additive internal function. (Closes #948 for the two scan-visible sites; `dane_https`, `svcb_https`, `subdomailing` and `txt_hygiene` remain)

### Added

- **SPF `all` qualifier and MTA-STS policy mode are exposed as structured, top-level signals (`@blackveil/dns-checks` 1.41.0 → 1.42.0, `PARITY_CORPUS_VERSION` 1.42.0; scoring model unchanged at 1.29.0).** **SCORE-NEUTRAL** — no score, grade, `passed`, severity or `SCORING_MODEL_VERSION` moved, and the scoring contract and parity fixtures pass UNEDITED. A compliance consumer asking "is SPF at `-all`?" or "is MTA-STS at `mode: enforce`?" previously had only finding prose to read, and prose inference is forbidden here; `mta-sts-analysis.ts` was in fact already parsing `mode:` and discarding it. These deliberately do **not** ride on finding metadata the way DMARC's `partialEnforcement` does: that pattern works only because `p=quarantine` always emits a finding, and it fails on precisely the states a compliance consumer must AFFIRM — `-all` emits no SPF finding and `mode: enforce` emits no MTA-STS finding at all, so a finding-attached signal could only ever infer compliance from the absence of a complaint. `buildCheckResult` therefore gains a fifth optional `metadata` param, spread conditionally exactly like `controlPresent` / `recordPresent` so absent stays absent, and typed readers `spfAllQualifier()` / `mtaStsPolicyMode()` are exported from `./scoring`; they validate against the union and return `undefined` for anything else, so a junk or future value cannot pass through as a trusted verdict. **UNMEASURED IS NOT A VALUE**: no SPF record reports no qualifier (not `~all`, not a default); an SPF record with no `all` term reports the DISTINCT member `no-all-mechanism`; an unreadable policy file or absent `_mta-sts` TXT reports no mode (NOT `none`). `spf` still sets neither `controlPresent` nor `recordPresent` — adding those would change what `isUnrebuttedAbsence` and the control-satisfaction predicates conclude, which is a behaviour change rather than a new signal. The `check:scoring-contract-change` gate is PATH-based, not behaviour-based, and fired here on surface (the diff touches `scoring/model.ts`, `scoring/index.ts` and `types.ts`); the MINOR bump is the correct response regardless, because a new public export and a new `CheckResult` field ARE a package-surface change and downstream consumers pin this package by version. (#987)
- **`evaluateSgeCompliance()` — a per-domain NZ Secure Government Email evaluator (Phase 1), in `@blackveil/dns-checks` 1.43.0.** **SCORE-NEUTRAL**, and carries **no version bump of its own** — it landed after #989 had already moved the package to 1.43.0. New tree `packages/dns-checks/src/sge/` (`types.ts`, `evaluate.ts`, `index.ts`) re-exported from the package root; no existing module changed except that export list, and no check, scoring code, `map_compliance` row or MCP tool was touched. It answers one question per domain across the six controls an agency is measured on — DMARC `p=reject`, SPF `-all`, DKIM, SMTP TLS, MTA-STS enforce, TLS-RPT. **THREE-STATE, NEVER A BOOLEAN**: every control is `satisfied` / `not_satisfied` / NOT-MEASURED with a typed reason (`check_absent`, `check_not_completed`, `signal_absent`, `policy_unreadable`, `selector_enumeration_inconclusive`, `no_mail_exchanger`, `no_transport_probe`), because a boolean compiles UNKNOWN silently into `false`, which on a security control is an affirmative adverse claim from zero evidence. All six controls are always present in the output; a domain reaches `compliant` only when all six are satisfied, and one unmeasured control yields `indeterminate`, never a pass. It **refuses to read** `passed` (which means "did not penalize", the #705/#706 defect), `controlPresent` as a generic presence oracle, any score/band/grade, and finding TEXT — discriminating on completion status plus the structured signals, via `isCheckMeasured` and the 1.42.0 readers `spfAllQualifier()` / `mtaStsPolicyMode()`. SMTP TLS is always `not_measured` unless a caller supplies an observation: this package never opens port 25, and the control is deliberately not inferred from an enforcing MTA-STS policy or a DANE record, which are DNS-side declarations of intent rather than evidence that a session negotiated TLS. A domain with no MX (or a null MX) has its three inbound transport controls excused to `not_measured` / `no_mail_exchanger` rather than failed — and can therefore never reach `compliant`, only `indeterminate` — while the three anti-spoofing controls are still evaluated, since MX is inbound and spoofing is not. The `health.govt.nz` regression fixture is the verbatim JSON of six `CheckResult`s this package's own check functions produced against LIVE DNS/HTTPS on 2026-09-13 at 1.42.0, and it pins a real trap: `p=reject` with `sp=none` scores 50 and raises a `high` finding, so every score-band or severity oracle reads it as failing DMARC, and the evaluator reports SATISFIED. (#990)
- **`sge_quickscan` — a new MCP tool answering "is THIS domain NZ SGE compliant?" (Phase 2).** **SCORE-NEUTRAL**: it is in `NON_CHECK_RESULT_TOOLS`, `scanIncluded: false`, and never contributes to `overall`/`grade`. Registered tool count 84 → **85** (public 80), established by running `test/audits/tool-count-ssot.audit.test.ts`, not by counting files. Free tier 5/day, the same cost class as `map_compliance`. It wraps `evaluateSgeCompliance()` and re-derives nothing; the rendered report keeps all three states per control plus the evaluator's `evidence[]`, so a caller can re-derive the verdict rather than trusting the headline. 🚨 **The output must never read as a clean bill of health**: SMTP transport TLS is structurally unmeasurable here, so a DNS-only verdict tops out at `INDETERMINATE`, and the headline says so in its first clause — _"this is NOT a pass and NOT a failure"_. An unmeasured control renders as NOT MEASURED with its own glyph; it is never shown as a pass, never as a failure, and never omitted — asserted against the RENDERED TEXT, not just the object. (#992)
- **The SGE subdomain exposure is reported as its own signal rather than a control downgrade (`@blackveil/dns-checks` 1.43.0 → 1.44.0, `PARITY_CORPUS_VERSION` 1.44.0; scoring model unchanged at 1.29.0).** **SCORE-NEUTRAL — measured, not asserted**: the scoring contract and every parity fixture pass UNEDITED, `SCORING_MODEL_VERSION` is untouched, and a gap-bearing and a clean domain produce identical `counts` and `verdict`, differing only in `advisories`. The `check:scoring-contract-change` gate is PATH-based and fired on surface, so the MINOR bump is the correct response. Implements the operator ruling on #991: **`p=reject; sp=none` SATISFIES the SGE `p=reject` control**, because RFC 9989 §4.7 scopes `sp` to _"existing subdomains … and not to the Organizational Domain itself"_, SGE's DMARC requirement names `p=reject` and never mentions `sp`, and SGE explicitly refuses `sp` as the subdomain remedy — it requires a `_dmarc` record on every sub-domain instead. The exposure is therefore surfaced as a new required `SgeEvaluation.advisories[]` array (typed `id`/`severity`, deliberately NOT the score-bearing `Severity` union) while **the verdict is still computed from controls alone**. Five typed DMARC readers are exported — `dmarcPolicyTag()`, `dmarcSubdomainPolicy()`, `dmarcNonExistentSubdomainPolicy()`, `dmarcPctTagPresent()`, `dmarcRecordInheritedFromParent()` — following the 1.42.0 pattern: no record yields no metadata, and a record omitting a tag yields the DISTINCT member `not-specified`, never `none`. 🚨 **`np` does not rescue `sp=none`**: RFC 9989's fallback chain is np → sp → p, so with `np` absent both existing AND non-existent subdomains are unenforced. A coherence lock pins the scorer and the evaluator to agree in direction across six record shapes with genuinely independent provenance — the scorer leg reads finding PROSE, the evaluator leg reads structured `CheckResult.metadata` the classifier neither reads nor writes — and three of the six make both go silent, so it is not asserting `true === true`. (#997)

### Removed

- **`pct` is no longer published as a live DMARC tag recommendation.** RFC 9989 (Standards Track, May 2026, obsoleting RFC 7489 and RFC 9091) REMOVES the `pct` tag (Appendix A.6), and the NZ SGE DMARC Deployment Guide lists it among tags that should not be used. Surfaced as an advisory rather than a finding, because finding severities are score-bearing and re-grading customers over a spec-currency fact would be a scoring change wearing a documentation hat. (#997)

## [3.78.0] - 2026-09-09

Scoring model 1.25.0, `@blackveil/dns-checks` 1.37.0 (parity corpus 1.37.0). No category weights, grade bands or severity penalties change.

### Changed

- **Vendor-neutral names for the registrar product-gap tooling and the brand-audit registrar view.** The registrar product-gap tools (`map_registrar_products`, internal-only, and `prioritize_portfolio_leads`) and the registrar-complement brand-audit view (`view='registrar_complement'`, wire version **2**, report IDs prefixed `reg_rpt_`; previously issued report IDs remain valid because the `reportId` pattern is prefix-agnostic) were renamed to vendor-neutral names. In the tools' structured output the registry-lock product key is now `registry_lock` (display name "Registry lock") and the per-lead product-recommendation field was renamed to `recommendedProducts`; prose headings no longer name a vendor. The view payload's anchor flag is `anchor.managedByRegistrar`, the registrar family key is `corporate domains registrar`, and in `brand_audit_get_report` the top-level registrar-complement key was renamed to `registrarComplement`. `normalizeRegistrar()` now emits the family label `CorporateDomains` for that registrar's regional entities, which reaches classification `reasons` strings. Brand audits enqueued with the previous view value before this deploy are dropped by the queue consumer (acked as malformed); start them again after deploy. No such audits exist at time of writing (usage of this view is nil). `scripts/promote-brand-report.mjs` now writes to the ignored `.client-reports/` directory — operators: rename the local report directory to `.client-reports/` on each machine; promoted report pairs are additionally ignored and commit-blocked by output shape (`*-discovery-report.json` / `.pdf`) wherever they sit. The repo-safety scanner's client-context phrase gate moved to the same hashed list mechanism the client-domain gate uses, so the guard no longer carries the phrase it blocks.
- **MIGRATION:** the previous tool names and view value are no longer registered (no alias); calls using them return the standard unknown-tool / invalid-view error. Update clients to the names above.

### Fixed

- **`check_zone_hygiene` no longer scores wildcard-synthetic "Internal subdomain resolves publicly" hits** (#930). The sensitive-name sweep (vpn, admin, staging, dev, test, corp, intranet, internal, portal, owa) treated any answer as a resolving host, so a zone with a wildcard record — every name answers — took ten `medium` findings plus "Excessive internal subdomain exposure" for hosts that do not exist and scored the category 0 (measured on futuresoft.dk). A random-label wildcard canary now precedes the sweep (one query; at most one more to confirm a round-robin wildcard answer), read raw so it carries both the addresses and the CNAME target the resolver followed. A hit is wildcard-synthetic when its CNAME target is the wildcard's (`*.zone CNAME <cdn>` pools hand each label a different address subset) or when every one of its addresses is a wildcard answer; synthetic hits fold into a single `info` "Wildcard DNS masks sensitive subdomain probing" observation with the names in metadata, any other hit keeps its `medium`, and only those count toward "Excessive". A dangling wildcard alias (CNAME, no address) still counts as a wildcard. The clean "No sensitive subdomains resolve publicly" verdict is withheld on a wildcard zone. If the canary itself fails the sweep is skipped and the signal abstains (`inconclusive` + `errorKind: 'dns_error'`, `partial` so it is not cached); when the SOA half produced no scored evidence the result is `checkStatus: 'error'` so scoring excludes the category rather than counting an unmeasured sweep as a clean 100. Non-wildcard zones are unchanged; the wildcard remains scored once, by `check_ns`. The AAAA-only and dangling-CNAME wildcard shapes this canary could not see are closed in #942.
- **`check_lookalikes` / `check_shadow_domains` / `discover_brand_domains` attributed every tenant of a shared hosting platform to the seed.** A candidate on the same one.com nameserver pair as the seed (`ns01.one.com` / `ns02.one.com`, which one.com assigns to every customer) was reported `owned_by_seed` / `strong` / confidence 1.00 on `ns_set_match` alone and worded as "shares 2/2 dedicated nameservers" — the mirror image of #263/#864, and a squatter hosting a lookalike at one.com would have earned the seed's `info` severity ceiling for free. one.com joins `SHARED_NS_APEXES`; the complete-match shared-provider arm now credits only POOLED providers (Akamai — `POOLED_SHARED_NS_APEXES`, injected as `isPooledSharedNsHost`, defaults closed), so a complete match on a uniform platform is `third_party` with the new `ns_shared_platform` signal and a rationale naming the platform hosts; the `ns_set_match` rationale no longer says "dedicated". `discover_brand_domains` already dropped shared-apex overlap, so listing one.com fixes it outright. Not `scan_domain`-score-affecting (both checks are `scanIncluded: false`; no model bump). (Closes #929)
- **The same false attribution on every other uniform-set nameserver platform.** #929's fix listed only one.com; any platform that hands every tenant the same NS set but was not in `SHARED_NS_APEXES` still reached the "dedicated" `ns_set_match` arm and reported `owned_by_seed` / `strong` on a complete match. Measured across 14,062 Tranco domains (two DoH vantages, 2026-09-09), the list now carries every platform on which an identical complete set was observed on unrelated tenants: Hostinger, Wix, Squarespace Domains (+ NS1 pools), Google Cloud DNS (five fixed sets — was pinned as unlisted), IONOS, Bluehost, Strato, Hetzner (Console and Robot), OVH, DigitalOcean, Linode, Vercel, Hover, DNSimple, DreamHost, SiteGround, Porkbun, EuroDNS, Dynadot, DNS Made Easy, Constellix, Azure DNS, Network Solutions, ClouDNS, Namecheap hosting/Spaceship, and the regional defaults of Alibaba, HiChina, DNSPod, dnsv4, share-dns, Xinnet, REG.RU, Timeweb, Beget, Selectel, RU-CENTER, Yandex, GMO, Sakura, ns14.net and Aruba. None is pooled; a same-platform candidate is `unattributed` (identical sets) or `third_party` (platform hosts plus its own), never `owned_by_seed`. Cloudflare and Route 53 stay ownership-bearing on the same measurement. Mechanism unchanged; not `scan_domain`-score-affecting. (Refs #939)
  - Enterprise-gated platforms measured uniform in the same sweep — a corporate brand-protection registrar, MarkMonitor, `digital.govt.nz` and UltraDNS — are deliberately NOT listed: a squatter cannot land on a seed's exact NS set there for the price of an account, so a complete-set match on those platforms stays ownership-bearing, and listing them would drop a paying customer's own defensive registration to `unattributed`; the audit pins each apex as absent (Refs #949).
  - Known residual: Gandi's legacy classic set `a/b/c.dns.gandi.net` is uniform but shares its apex with per-zone LiveDNS, and the set keys on the apex — it stays unlisted (pinned in the audit as a residual).

- **Check abstentions now carry one shape everywhere: score 0, `passed: false`, `partial: true`, excluded from the scan score** (#900 follow-up, #946; `@blackveil/dns-checks` **1.37.0**, parity corpus 1.37.0). Nine sites disagreed: `check_ssl`'s inconclusive lane kept a **score of 60** with its connection-failure finding, `check_dnskey_strength` returned **100 / passed** on a DNS error, `check_root_server_set` and `check_authoritative_dns_infra` returned 100 when the probe was unavailable, and `check_http_security` / `check_subdomain_takeover` budget cuts lacked `partial` and were cached for the full TTL. A new audit (`test/audits/check-abstention-shape.audit.test.ts`) pins every `checkStatus: 'error' | 'timeout'` emission site to the shape.
- **`explain_finding` still gave the pre-#927 SPF `~all` guidance** (#909 residual, #936): it called `~all` the recommended terminator under an enforcing DMARC policy. It now describes `~all` as the interim posture under `p=none` and recommends `-all` once DMARC enforces, matching what `check_spf` scores. `docs/scoring.md` and the finding-data sweep test follow. A dead duplicate of the DMARC RUA authorisation helper was removed.
- **`map_supply_chain` reported an RFC 7505 null MX (`0 .`) as a critical dependency named `""` and a deny-all CAA `issue ";"` as a certificate authority named `";"`** (#932, #933). Both are directives, not providers; they are now surfaced as informational rows, and `issue "ca.example; validationmethods=dns-01"` names the CA, not the whole parameter string.
- **`rdap_lookup` no longer reports `registrantPrivacy: false` after a failed or registry-omitted lookup** (#931, #935). Registries that omit the registrar by policy (Punktum `.dk`) are classified `redacted`; a missing or errored WHOIS fallback leaves the field absent instead of asserting "not private". The `bv-whois` shim omits the key on its short-circuit paths (needs its own deploy).
- **The dead Worker-side `mx-analysis` duplicate is gone** (#940); its five behaviours are pinned against the package module that actually runs.

### Added

- **Cron alert `client_ip_header_missing`** (#896, #938): a 15-minute D1-backed lane over `mcp_access_log` raises an operator alert when more than 5% of public-door rows in the last 24 hours (minimum 20 rows) arrived without `cf-connecting-ip`, and the daily digest carries `client_ip_audit: …` as its positive control. Measured at 80–94% missing on the custom domain on 2026-09-09; the cause is zone-level header removal, not the Worker. `npm run audit:client-ip-headers` runs the same query on demand.

### Removed

- **Partnership demo material** (#951): the `docs/demos/` tree and vendor-specific wording in AGENTS.md, SECURITY.md, CONTRIBUTING.md, the tenant-ops runbook and the threat model. Historical changelog entries that named the vendor are redacted in place (see the note at the top of this file).

## [3.77.0] - 2026-09-08

Scoring model 1.24.0, `@blackveil/dns-checks` 1.36.0. No category weights, grade bands or severity penalties change; several finding severities do, so scores move for affected domains.

### Changed

- DKIM key strength: a 1024-bit RSA key is now `medium` rather than `high`. RFC 8301 §3.2 permits 1024 bits and recommends 2048, so a conforming key was being reported as a serious deficiency. Revoked and truncated keys rise to `high` — a truncated key cannot verify a signature at all.
- A set of revoked DKIM selectors no longer reports the domain as non-sending. Selector probing cannot rule out active keys under names that were never probed, so the finding now states what was observed instead of inferring intent.
- SPF soft fail (`~all`) is `info` when DMARC is explicitly in monitoring (`p=none`), which is the correct posture while a sender inventory is being built, and `low` under DMARC enforcement. Unknown or missing DMARC remains `low`.
- `check_ssl` no longer reports origin TLS protocol versions or legacy-TLS findings. The browser-based probe observes its own TLS-terminating proxy handshake rather than the origin's, so the signal described the probe rather than the scanned host. Scans now report the assessment as not performed.

### Fixed

- DMARC external aggregate reporting authorization (RFC 9990 §4) now compares organizational domains discovered by DNS tree walk and builds the authorization record from the policy owner. A subdomain inheriting an organization-level DMARC record previously probed the wrong name and could be reported as unauthorized when it was correctly configured.
- A DNS failure while checking reporting authorization records an explicit not-assessed result instead of passing silently, and marks the check partial so it is not cached.
- Bounded the DNS fan-out of reporting-authorization checks. An unbounded `rua=` destination list combined with per-destination organizational lookups could expand a single DNS record into a large number of subrequests.
- Transient DNS failures in the nameserver, MX and CAA checks are no longer written to the five-minute result cache, so a resolver blip is retried on the next scan rather than pinned. Scores are unaffected — these categories were already excluded from scoring when a check could not complete.
- DNS-over-HTTPS queries now start each attempt's timeout when the request is dispatched rather than while it waits for a connection slot, so a queued query no longer spends its allowance waiting. Timeout errors are retried alongside aborts.
- `map_supply_chain` labels self-hosted nameserver and mail-exchange infrastructure explicitly instead of omitting it, matching how self-hosted SPF is already reported.

### Added

- `npm run audit:client-ip-headers` — a read-only aggregate audit of client-IP header presence on the public request path that reports an unknown result rather than a healthy one when there is insufficient evidence.

## [3.76.1] - 2026-09-06

### Fixed

- Create tenant monitoring cycles before publishing scan work, and recover completion counts from persisted scans without double-counting retries.
- Compare partial monitoring cycles against each measured domain's latest complete prior observation. Preserve earlier findings for unmeasured domains and retain queue failure alerts.
- Match individual findings within a category so unchanged findings do not emit false severity-change alerts.
- Keep configured static API keys independent of stale entitlement cache entries while preserving owner IP restrictions.

## [3.76.0] - 2026-09-05

### Added

- Add the `blackveil` hosted-MCP CLI for scan, check, batch, policy, drift, and evidence verification, while preserving the `blackveil-dns-mcp` executable. Requests have command-wide deadlines, bounded responses, and exact JSON-RPC response correlation.
- Add versioned SHA-256 evidence snapshots for integrity verification. A matching digest verifies content integrity, not authenticity.

### Fixed

- Reject incomplete drift baselines with exit code `4` before contacting the server, preventing missing measurements from becoming misleading drift comparisons. Complete baselines remain usable when their measured security verdict fails.
- Describe missing external DMARC aggregate-report authorization as a conditional delivery risk and cite RFC 9990 section 4. Detection and scoring are unchanged.

### Changed

- Add the registry entry title and website URL.
- Update reviewed runtime and development dependencies, including Hono, Zod, tldts, Wrangler, and CodeQL.

The CSP and SMTP STARTTLS prototypes remain unregistered, unscored, unexported, and unavailable through the CLI. Scoring model 1.23.0 and dns-checks 1.35.0 are unchanged.

## [3.75.1] - 2026-09-04

Hotfix withdrawing 3.75.0's DANE pin verification: the probe it relied on cannot see the origin's certificate. **Scoring change — `SCORING_MODEL_VERSION` 1.22.0 → 1.23.0** (upward only, 75 → 95 for the falsely mismatched). `@blackveil/dns-checks` 1.34.0 → 1.35.0 (`PARITY_CORPUS_VERSION` in lockstep) — bv-web-prod re-vendor required.

### Fixed

- **`check_dane_https` scored correct TLSA pins as a `high` mismatch (model 1.23.0).** bv-tls-probe captures the served certificate from a headless browser inside Cloudflare Browser Rendering, and that browser is behind a TLS-terminating proxy that re-signed every non-Cloudflare origin measured with a per-session "Mockttp Cert - DO NOT TRUST" CA (Cloudflare-fronted origins were not measured). Post-deploy verification of 3.75.0 caught it: fedoraproject.org's real key matches its `3 1 1` record on every proxy node, yet prod compared a Mockttp leaf (absent from every CT log) and reported "pin does not match the served certificate" (category 75). kernel.org and www.debian.org captured the same way. Every comparison from that vantage is a guaranteed mismatch, so pin verification is now **kill-switched** (`DANE_PIN_VERIFICATION_ENABLED = false` in `src/lib/tls-probe-binding.ts`, a switch not a deletion): with the binding present the check hands the analyzer no certificate, reports the new permanent `notAssessedReason: 'probe_vantage_intercepted'` (`certificateProbe: 'failed'`) at the unchanged `low` 95, spends no probe call, and caches normally. The 1.22.0 verified/mismatch ladder stays in the package for a future capture that genuinely observes the origin. Self-hosts and free-tier scans are bit-for-bit unchanged; maturity staging is unchanged (DANE earns no Stage-4 credit until a real capture exists — one of six hardening signals, never a sole gate). (PR #907, closes #906; probe follow-up bv-web-prod#2848)

## [3.75.0] - 2026-09-04

Correctness release closing #841: DANE-HTTPS TLSA pins are now verified against the certificate the host actually serves. **Scoring change — `SCORING_MODEL_VERSION` 1.21.0 → 1.22.0.** `@blackveil/dns-checks` 1.33.0 → 1.34.0 — bv-web-prod re-vendor required (bv-web-prod#2842).

### Scoring

- **DANE-HTTPS pins are verified, and the inversion is gone (model 1.22.0).** `check_dane_https` obtains the served leaf and chain from the operator-only bv-tls-probe service (bv-web-prod#2843: CDP `Security.visibleSecurityStateChanged`, host-pinned to the exact TLSA owner, leaf-first order verified by issuer linkage, SPKI digests proven byte-exact against OpenSSL) and compares every TLSA association per RFC 7671 — usage 1/3 against the leaf, usage 0/2 against any chain entry, selector 0/1, matching type 0/1/2. Ladder: **verified 100 > every unverified state 95 > mismatch 75**. A matching association → `info` with `certificateMatchVerified: true`; no association matching a captured certificate → `high` "DANE TLSA pin does not match the served certificate" (worded and structured so it can never arm the critical-gap ceiling); absence, self-hosts without the probe, and probe-attempted-but-no-certificate (pending cold cache, off-host redirect, host mismatch, unreachable, truncated chain) all keep the ratified `low` 95 with `certificateProbe` + `notAssessedReason` metadata — transient reasons are `partial` and retried, permanent ones cache normally. Self-hosts are bit-for-bit unchanged. Maturity Stage 4 now credits a DANE pin only when `certificateMatchVerified: true`; unverified SMTP pins no longer promote. (PR #901, closes #841)

### Changed

- `bv-tls-probe` `/probe` responses now carry `certificate` (leaf DER/SPKI, SHA-256/512 digests, ordered chain with per-entry digests and `spkiDer`, `chainTruncated`/`chainLength`/`chainDerTruncated`, SAN cap) or `certificateError`; a captured chain proves reachability so Cloudflare-fronted hosts are no longer discarded as `reachable: false`. The Zod schema in `tls-probe-binding.ts` accepts all of it as optional passthrough. (bv-web-prod#2843)

### Fixed

- **`check_lookalikes` was throttling itself.** The DNS phases fanned ~90 NS queries and 20-wide A/MX batches at once with 2–3 s timers armed at call time; Cloudflare Workers hold six simultaneous connections, so queued queries aborted unsent, and each lame delegation parked a slot for its whole timer (openai.com: 13 % inherent unresolved became 84 %, and the #865 rollup abstained on a self-inflicted blind spot). Phases now run in six-wide pools with dispatch-armed deadline signals and per-phase budgets that preserve the enrichment window; deadline-cut probes are counted unresolved with a reason (`unresolvedByReason`) beside the unchanged `enumeration` stats; the caller's deadline now reaches the secondary-resolver confirmation in the shared DoH transport; `hasWebContent` no longer manufactures a HIGH corroborator from a timeout. Measured locally: openai.com 13/76 resolved/unresolved → 54/7; cohere.com 28/40 → 39/0 complete. (PR #903; follow-up to #865, #867)

## [3.74.0] - 2026-09-03

Correctness release closing the open issue backlog: abstention-doctrine fixes across MTA-STS, subdomain discovery and lookalike analysis, plus attribution of header-less public traffic. **Scoring changes — `SCORING_MODEL_VERSION` 1.18.0 → 1.21.0** (1.19.0 and 1.20.0 were merged after 3.73.3 and ship here for the first time; both operator-ratified). `@blackveil/dns-checks` 1.32.0 → 1.33.0 — bv-web-prod re-vendor required.

### Scoring

- **DMARC `p=none` is a missing enforcement control (model 1.19.0).** The finding moves `medium` → `high` with `missingControl: true`, zeroing the dmarc category and arming the critical-gap ceiling in the mail profiles only. Downward only for p=none domains. (PR #877)
- **`web_only` weights the non-sender lockdown (model 1.20.0).** spf 0→2, dmarc 0→3, mx 0→1 so a fully spoofable unconfigured no-MX domain and a locked-down one no longer score identically. Weights only, no ceiling. (PR #878)
- **MTA-STS no longer scores the scanner's own failures (model 1.21.0).** A policy fetch that timed out, was robots-disallowed or hit an egress error, and a TLS-RPT/`_mta-sts` lookup that threw, were scored as `medium`/`low` deficiencies (category 85/95). They now return the standard not-assessed shape (`checkStatus: 'error'|'timeout'`, `partial: true`, an `info` finding with `notAssessedReason`), so the category is excluded and renormalized and the transient-zero retry can fire. A confidently measured MTA-STS finding is never discarded by a sibling probe failure. Definite answers (HTTP non-2xx, empty TXT) are unchanged. `validate_fix` now abstains instead of reporting `not_fixed` on an unmeasured check. (PR #898, closes #889)

### Fixed

- **`check_lookalikes` registration ages were null for most `.com` candidates.** The enrichment fan-out issued every RDAP and HEAD probe at once with pre-armed 2.5 s timers; Cloudflare Workers hold six simultaneous connections, so everything behind the first slot-fill aborted unsent and fail-softed to null — also manufacturing `hasWebContent: false` (a HIGH corroborator) for hosts never probed. Probes now run in bounded pools (RDAP 4, HEAD 2), mail-capable candidates first, under an enrichment deadline, and unknown ages carry `ageUnknown: true` + `registrationLookup` reason instead of a bare null. (PR #894, closes #867)
- **Throttled `check_lookalikes` runs no longer publish hard counts at `high`.** At ≥ 50 % unresolved permutations the threat rollup abstains (`notAssessedReason: 'enumeration_throttled'`, `partial: true`); any incomplete run words counts as a floor ("At least N") and carries the enumeration stats and `ageUnknownCount` in the rollup metadata. (PR #892, closes #865)
- **Short seed labels no longer drive the lookalike rollup.** For a seed label under 5 characters (`x.ai`, `meta.com`) every same-length domain is one edit away, so the rollup abstains (`seed_label_too_short`) instead of naming independent registrations as pre-phishing staging; members at `attributionConfidence: 'uncorroborated'` are excluded and cap the rollup severity. (PR #895, closes #863)
- **`discover_subdomains` presents a degraded count as a floor.** When a consulted CT source failed, a contributing index was not read to the end, or the result is stale, the payload carries `countBasis: 'floor'`, `minSubdomainsObserved` and `concreteSubdomains` (wildcards split out), the caveat is `low` and names the failed source, and headlines read "at least N". (PR #893, closes #866)
- **Public access-log rows without `cf-connecting-ip` are attributable.** Such rows collapsed into one `ip_hash='unknown'`; they now carry an `n_`-prefixed locality key (asn+colo+country) and `ip_masked='no-cf-header'`. Investigation showed the header is absent for nearly all custom-domain traffic — tracked as #896. (PR #891, closes #876)

### Documentation

- Wrote the `@blackveil/dns-checks` package/parity-corpus lockstep rule into the `bv-mcp-release` skill, naming the CI gates that enforce it and the gap between them. (PR #890, closes #855)

## [3.73.3] - 2026-09-01

Documentation and production release completing the guarded capacity-test rollout. No scoring changes — `SCORING_MODEL_VERSION` stays 1.18.0.

### Added

- Added the production capacity measurement procedure, operator runbook, dated test report, and Cloudflare DDoS activation record. (PR #874)

### Changed

- Clarified that Cloudflare mitigation, generator exhaustion, dropped iterations, and source-path failures invalidate a service-ceiling result. (PR #874)

## [3.73.2] - 2026-09-01

Operational release adding a guarded production-capacity harness. No scoring changes — `SCORING_MODEL_VERSION` stays 1.18.0.

### Added

- Added a temporary, IP-restricted load-test credential that fails closed and receives owner-equivalent quota without exposing permanent operator keys. (PR #872)
- Added local k6 edge, MCP protocol, DNS, scan, and realistic mixed-workload lanes with SSE and JSON-RPC semantic validation, independent health probes, automatic stop conditions, and sanitized evidence output. (PR #872)

### Changed

- Ceiling stages now reject dropped generator iterations and record latency tails, response sizes, schema failures, quota responses, and WAF responses so client saturation cannot be misreported as server capacity. (PR #872)

## [3.73.1] - 2026-09-01

Performance and resilience hardening for synchronous and asynchronous scan orchestration. No scoring changes — `SCORING_MODEL_VERSION` stays 1.18.0.

### Added

- Added owner-scoped `batch_scan_start`, `batch_scan_status`, and `batch_scan_findings` tools backed by a bounded Cloudflare Queue consumer, deterministic idempotency, execution leases, seven-day results, retries, and a dead-letter queue. (PR #870)
- Added machine-queryable timeout, rate-limit, cancellation, batch-budget, and partial-work Analytics Engine outcomes with scheduled alerting. (PR #870)

### Changed

- Propagated cancellation through scan orchestration and capped shared outbound DNS concurrency at five connections per invocation. (PR #870)
- Persisted shared CertSpotter cooldown state and honored upstream `Retry-After` guidance across requests to prevent repeated 429s. (PR #870)

## [3.73.0] - 2026-08-31

Small release shipping the immutable scoring behavior contract and an honesty fix for budget-truncated batches. No scoring changes — `SCORING_MODEL_VERSION` stays 1.18.0.

### Added

- **The scoring behavior contract is now published as code.** `@blackveil/dns-checks` (1.30.0) exports `SCORING_CONTRACT` — an immutable, canonically-serializable snapshot of profile semantics and comparison classes — with CI gates (`scoring-contract-change-check`, pack-integrity) that fail any change to scoring behavior that does not advance the contract release. Runtime scan behavior is unchanged. (PR #862)
- **`batch_scan` now surfaces its budget-dropped tail at batch level.** A batch that exhausts its wall-clock budget previously stamped dropped rows `error: 'batch_budget_exceeded'` per row only, so callers that skipped per-row `measured` inspection silently treated those domains as unscored. The compact payload now carries `incomplete: boolean` plus `unscanned: string[]` (input order, recoverable via a smaller follow-up batch), derived by the `budgetExceededDomains()` predicate — budget class only, never invalid-input or scan-threw placeholders. (PR #868)

## [3.72.0] - 2026-08-31

Correctness release for DNSSEC and DANE scoring, plus deterministic OAuth rate-limit coverage and an advisory scoring-version governance gate.

### Fixed

- **DNSSEC islands of trust are no longer misclassified as bogus chains.** A child publishing DNSKEY records without a parent DS is insecure rather than bogus under RFC 4033 semantics: answers remain available but are not authenticated. `check_dnssec` now scores this posture 60, aligned with an unsigned delegation, instead of zeroing the critical category and capping the whole domain at grade D. (#851, PR #860)
- **Syntactically valid but certificate-unverified TLSA records no longer earn a perfect DANE score.** Until the check receives the live served certificate or SPKI, it now records `certificateMatchVerified: false` with a low deduction and explicit operator guidance. (#841, PR #860)
- **OAuth rate-limit tests no longer share fixed cross-file client buckets.** Each test generates a unique RFC documentation-range IPv6 address with Web Crypto while preserving same-test concurrency semantics, eliminating order-dependent full-suite failures. (#857, PR #860)
- **The lookalike seed-NS retry regression test now exercises a candidate the generator can actually produce** and cites the correct originating issue, preventing a vacuous assertion. (#858, PR #860)

### Changed

- **Scoring model 1.18.0.** DNSSEC-island results move upward from the erroneous critical zero to 60; domains publishing unverified TLSA records move downward from an unsupported 100 to 95.
- **`@blackveil/dns-checks` 1.29.0** with `PARITY_CORPUS_VERSION` advanced in lockstep so cached results cannot preserve the prior scoring shapes.
- Added an advisory CI gate that warns when scoring-sensitive files change without either a scoring-model version update or an explicit `no-scoring-change` decision. (#856, PR #860)

## [3.71.0] - 2026-08-30

Continues the evidence-fidelity line of 3.70.0, from the other direction: 3.70.0 stopped checks stating what they never measured, and this release stops a _failed measurement_ being scored as a finding. Three of the four fixes are cases where a transient DNS failure was recorded as a confident deficiency.

### Fixed

- **check_dnssec no longer grades a signed domain D because a DS lookup timed out.** A DS or DNSKEY probe that THREW, next to published DNSSEC material on the other leg, was recorded as a MEASURED broken chain: `missingControl: true` zeroed the category, and because `dnssec` is critical in all six profiles the `criticalGapCeiling` then capped the WHOLE domain at 64. A genuinely signed zone took a grade D from a resolver hiccup. The unmeasured shape now returns the standard non-answer contract (`checkStatus: 'error'` + `score: 0` + `partial: true`), so the category is excluded from the score and renormalized, the transient-zero retry can fire, and the non-answer is not cached. `controlPresent` becomes `undefined` rather than `false` — "could not be determined", not "measured, not working". ⚠️ **Scoring model 1.16.0** — upward-only, and only for scans that hit the failed-probe path. (PR #850)
- **check_dnssec_chain no longer ranks a bogus chain above an unanchored one.** The termination findings were given a decoupled −40 penalty (→ 60) to match check*dnssec's unsigned posture, but the older `Broken DNSSEC chain` finding kept the raw `high` −25 → **75** — so a chain validating resolvers return SERVFAIL for scored \_better* than one that merely is not anchored. Now `penaltyOverride: 55` (→ 45), giving `bogus < island = unsigned < validating`. The break and termination findings were also emitted independently, and nothing caps this category, so their penalties were additive: a zone with a DS but no DNSKEY scanned at a subdomain fired both (score 5) and two broken zones summed to 0 — both below the floor the ordering exists to establish. They are now one mutually-exclusive chain, since a chain breaks in exactly one place. ⚠️ Standalone tool (`scanIncluded: false`, category outside the `CheckCategory` union) — no domain is re-graded, and the scoring model is unchanged. (#851, PR #852)
- **check_dnssec_chain now discloses the AD flag instead of discarding it — and deliberately does not score it.** `chainComplete` was computed from linkage alone and never consulted `adFlag`, so a chain whose validation was failing reported complete with no finding. An earlier cut of this fix scored a measured `AD=false` as a −55 verdict; that was **wrong and was withdrawn on measurement**: Cloudflare DoH returns `AD:false` for correctly-signed zones depending on the answering POP and its cache (sampled 2026-08-30 — `verisign.com` false on two of three consecutive queries while Google returned true throughout, and Cloudflare itself returned `AD:true` for other record types of the same name in the same minute; roughly one in five sampled signed domains). The flag is now surfaced at `info` with no penalty. A sound bogus verdict needs RRSIG verification this tool does not perform; tracked on #851. Separately, a failed AD probe no longer reads as a measured `false` — the summary reports `not measured` rather than printing the initialiser. (PR #852)
- **check_lookalikes: the seed NS probe no longer races its own permutation fan-out.** The scanned domain's NS and MX lookups shared a `Promise.all` with the ~66-probe permutation burst and used the lean no-retry `PHASE1_DNS_OPTS`. That one lookup gates EVERY ownership verdict in the run — when it fails, all candidates degrade to `unmeasured` and impersonation-shaped findings are withheld wholesale — so the preset with the least resilience was applied to the query that could least afford to lose. Measured 2026-08-31: `meta.com` reported `seedNsUnresolved: true` on 2 of 2 idle runs while a standalone DoH NS query returned 4 answers. The seed is now resolved before the fan-out, with its own `SEED_DNS_OPTS` (retries). (PR #853)

### Changed

- **check_dmarc / generate_records no longer emit `adkim=s` / `aspf=s` as default advice.** Generated records now use relaxed alignment — the RFC 7489 default and the safe choice when the sending topology is unknown — with a warning explaining the trade-off. Strict alignment narrows each mechanism to an exact domain match independently, and DMARC still passes if either SPF or DKIM aligns, so the cost is lost redundancy rather than outright failure: a sender whose return-path sits on a subdomain (most ESP-relayed mail) loses its SPF leg, and a later DKIM failure then becomes a rejection instead of a survivable one. The `explain_finding` remediation text was reworded to match. (#842, PR #849)

### Fixed (documentation)

- The 3.70.0 entry for `check_dnssec_chain` claimed its island-of-trust posture matched "check_dnssec's posture for unanchored DNSSEC". It matches the **unsigned** posture; check_dnssec scores an unanchored zone 0. Corrected to state the divergence and point at #851 rather than documenting it away.

## [3.70.0] - 2026-08-30

Evidence-fidelity release: every fix here stops a check from stating something it never measured. Supersedes 3.68.0/3.69.0/3.69.1, which were tagged but never deployed — prod last served 3.67.0.

### Fixed

- **check_ssl no longer reports "HTTPS and HSTS properly configured" for an apex it never measured.** An HTTPS→HTTPS redirect skipped HSTS analysis entirely, and the resulting empty finding set printed as a clean pass. HSTS on the redirect hop is now analyzed directly; when the hop carries none, the chain is followed (up to 3 hops, one shared deadline) and the terminal response is scored — the deployment shape the March 2026 guard existed to protect. An unresolvable or no-content chain terminal routes to the inconclusive lane rather than a scored absence. Cross-host hops go through `safeFetch` (attacker-controlled `Location:` targets). (#839, PR #843, building on a community fix from @mikemikimike in PR #840)
- **check_dnssec_chain no longer scores an island of trust 100.** A target publishing a DNSKEY with no DS at its parent reported `chainComplete: true` — despite the chain from the root anchor terminating at the parent, which validating resolvers treat as insecure. It now reports `chainComplete: false` with a high finding and `penaltyOverride: 40` (category → 60), matching check_dnssec's posture for an **unsigned** zone. ⚠️ It does NOT match check_dnssec's posture for this shape: check_dnssec scores an unanchored zone 0 via `missingControl`, a 60-point divergence between the two surfaces that is tracked on #851 and is an operator scoring decision, not an oversight. A DS lookup that merely timed out is excluded from that verdict and reported as unmeasured instead. (#834, PR #844)
- **check_dane_https no longer calls a TLSA pin "Valid" without checking it.** The check verifies syntax, never the pinned data against the served certificate, so a stale DANE-EE pin read as a verified pass. The finding now says the record is present and well-formed, states plainly that no certificate comparison was made, and carries `certificateMatchVerified: false`. Real pin verification needs a served-leaf/SPKI source the Worker does not have; tracked on #841. (PR #845)
- **check_dmarc no longer recommends `aspf=s` unconditionally.** Strict SPF alignment only strengthens DMARC when every sender's return-path domain matches the From domain — untrue for most ESP-relayed mail, where following the advice deletes one of two authentication legs. Measured on our own domain: every ESP-sent message failed SPF alignment under `aspf=s`, and 21 legitimate messages were rejected outright when DKIM also failed. The finding is now advisory (`info`) and states the precondition. ⚠️ **Scoring model 1.15.0** — upward-only, +5 on `dmarc` for `aspf=r`/unset. (#842, PR #846)
- **check_lookalikes no longer publishes a contrary ownership attribution under throttling.** A run with 63 of 94 lookups unresolved reported a brand's own defensive registration as `third_party` with "no ownership signal links it" — signals that were unfetched, not absent. A degraded comparison now yields `unmeasured` and withholds the impersonation-shaped finding, and the run is marked partial so the non-answer is not cached. (#832, PR #847)
- **check_lookalikes now surfaces registered-but-dark candidates.** A confusable resolving NS with no A/MX was dropped silently, rendering "held and dark" identically to "unregistered". Such candidates now emit an informational finding with the ownership lane applied, never scored as impersonation-capable. (#831, PR #847)
- **check_root_server_set and authoritative_dns_infra validate probe responses before analysis.** A malformed or unexpected probe payload could reach the analyzer and be read as evidence. (PRs #837, #838)

## [3.69.1] - 2026-08-29

Patch release folding in two post-3.69.0 follow-up fixes so the deploy ships from a tagged commit (3.69.0 was tagged but never deployed; this supersedes it).

### Fixed

- **http_security + ssl: no-content guard gaps closed** — the 204/205 guard from #806/#819 now also covers the https leg, the mixed dual-fetch shape (one leg a real page, the other a 204), and no longer lets a transient no-content result enter the cache. (PR #835)
- **check_dnssec_chain: a chain broken at an unsigned ANCESTOR zone is now flagged** — the #810/#820 fix covered only the target zone itself; an early-stopped walk over an unsigned intermediate could still present the accidental-pass shape. (PR #833)

## [3.69.0] - 2026-08-28

Correctness release: twelve fixes from the 2026-08-28 full-tool scanner validation sweep (issues #806–#815, #828 filed from the same campaign). Every fix shipped as its own reviewed PR.

### Fixed

- **http_security + ssl: a no-content 2xx (204/205) is no longer scored as a measured page.** A 204 terminal response previously flowed into header analysis with an empty header set and emitted the full confident missing-header slate (false "No X-Frame-Options" on google.com), and the ssl HTTP-redirect probe quoted the anomalous status as evidence. Both now route to the established unmeasured shape — `checkStatus: 'error'`, excluded from scoring, retryable — never `missingControl`. (#806, PR #819)
- **Finding prose is no longer mangled by the injection-guard sanitizers.** The MCP serializer's character class had drifted from the dns-checks class and consumed `_`, `(`, `)` — stripping underscores from DNS labels (`_25._tcp` → `25. tcp`) and garbling the SOA-expire message; the SOA templates also carried a bare `<` eaten one layer deeper. The worker class is narrowed back into parity (all code-fence/link/HTML injection characters still stripped, behavioral parity test added), and the three SOA templates are reworded. (#807, PR #821)
- **assess_spoofability no longer scores DKIM 0 for a domain whose only discovered selector is revoked.** The revoked-posture escape hatch required more than one selector; a single-revoked-selector domain (google.com) fell through to a hardcoded 0 while scan_domain scored the same DNS 85. Revoked-only now maps to `not_applicable` regardless of selector count. The check-side scoring cliff (1 revoked selector → 85, 2 → 100) is deliberately untouched — operator-gated, tracked on #808. (#808, PR #816)
- **`formatCheckResult` no longer prints "✅ Passed" for unsatisfied controls.** `passed` means "not penalized", not "control exists" (the fourth surface of the #705/#706/#725 class). Completed checks that passed but carry measured medium+ findings now render "🟡 Passed with findings" via `isSatisfiedControl`. Display-only; the analytics verdict is a tracked follow-up. (#809, PR #822)
- **check_dnssec_chain scores an unsigned target zone 60, not an accidental 100.** The unsigned state emitted only an info summary (zero penalty → "✅ Passed 100/100"). It now emits the same high + `penaltyOverride: 40` finding as check_dnssec, aligning the two DNSSEC surfaces. Standalone tool only — no scan re-grade. (#810, PR #820)
- **check_resolver_consistency no longer reports SPLIT_HORIZON for every domain with TXT records.** Cloudflare's DoH JSON quote-wraps TXT strings and Google's does not; the normalizer never stripped the quoting, so the TXT comparison structurally always differed. TXT presentation quoting is now normalized (multi-string segments collapsed, symmetric unescaped outer pair stripped), with the residual byte-identical-collision ambiguity documented and pinned as a known limitation. (#811, PR #817)
- **check_authoritative_dns_infra no longer asserts "checks passed" on zero conclusive evidence.** The pass finding fired whenever no failure finding existed — including when all 22 capabilities were inconclusive, contradicting the structured fields in the same payload (the untouched half of #786). It is now gated on at least one conclusive pass, with an honest inconclusive finding otherwise. (#812, PR #824; same pattern applied to check_root_server_set's analyzer in PR #827, where the state is currently unreachable but defended)
- **check_srv: directory/M365 coverage and honest wording.** Added `_ldap._tcp`, `_ldaps._tcp`, `_sipfederationtls._tcp` (16 → 19 prefixes), plaintext-LDAP-without-LDAPS now flagged like plaintext IMAP/POP3, and the "No SRV records found" claim is scoped to the probed prefix set instead of asserting a domain-wide negative. (#813, PR #823)
- **check_rbl: dead SORBS zone removed.** SORBS shut down in 2024; the whole domain NXDOMAINs, so "not listed" there was unfalsifiable yet counted toward a `deterministic` clean-on-7-RBLs verdict. Coverage is now honestly 6 zones; a liveness-sentinel is a tracked follow-up. (#814, PR #818)
- **map_compliance: implemented-but-flagged controls report `partial`, not `fail`.** The #726 severity floor (deliberate, untouched) flipped controls whose checks passed with medium-only hygiene findings to hard compliance FAILs ("google.com fails SPF Authentication" on a TXT-size finding). A new `classifyControlSatisfaction` tier maps passed-with-medium-only to `partial` — excluded from the pass percentage, rendered as non-certifying — while `isSatisfiedControl` and its #706/#725 consumers are byte-identical. The #726 wiz.io shape stays non-certifying (partial, never pass), pinned by regression test. (#815, PR #825)
- Runtime-dead `src/tools/ssl-analysis.ts` duplicate deleted (its divergence from the #819-patched package copy would have resurrected the 204 defect via any future import); unique test coverage ported to the package suite first. (PR #826, #621 precedent)
- typecheck-tests ratchet housekeeping: fixed the out-of-union category cast regression from PR #822 and banked a stranded mock-typing improvement from PR #824 (baseline 742 → 739). (PR #829)

### Changed

- `@blackveil/dns-checks` **1.26.0 → 1.27.0** with `PARITY_CORPUS_VERSION` in lockstep (core check source changed in #819/#821). As always, the corpus-version bump invalidates cached scans on deploy — intended, so pre-fix cached shapes age out. bv-web-prod's vendored tarball should be re-vendored to 1.27.0 per the coupling checklist.
- **No scoring-model policy change** — `SCORING_MODEL_VERSION` unchanged: no weight, tier, grade band, severity penalty, or profile rule moved. Score movements in this release are measurement-honesty fixes (a false finding removed, an unmeasured probe excluded) and standalone-tool corrections.

## [3.68.0] - 2026-08-27

**No scoring-policy change.** `SCORING_MODEL_VERSION` remains **1.14.0** — no
weight, threshold, severity penalty, profile-selection rule, or grade band
moves. `@blackveil/dns-checks` moves **1.25.0 → 1.26.0**, with
`PARITY_CORPUS_VERSION` in lockstep, because the core package's network and
response-boundary behavior changed. This intentionally cold-starts scan caches.
Results at oversized, slow, redirecting, or robots-gated network edges can now
become explicitly inconclusive instead of consuming an unbounded response; no
new scoring rule is introduced.

### Security

- **Authenticated session identity is now authoritative across every internal
  trust boundary** (#803). OAuth mint/revoke, tool delegation, Brand Watch
  cleanup and webhook delivery, tenant operations, M365, TLS, recon, grade
  probes, and internal web calls use distinct capabilities and fail closed on
  missing, ambiguous, or mismatched caller identity.
- **OAuth and quota state transitions are atomic and bounded** (#803).
  Registration and token flows enforce exact redirect parsing, PKCE, issuer,
  lifetime, generation, and revocation contracts; trial, anonymous, tenant, and
  reservation limits are principal-scoped and cannot be bypassed by concurrent
  requests.
- **Untrusted network input is bounded before allocation and decode** (#803).
  HTTP redirects and bodies, DNS and raw TCP exchanges, SSE streams, cache
  cardinality, ancillary destinations, and WHOIS connect/open/write/read phases
  now have explicit budgets, sanitized failure categories, and safe unread-body
  disposal.
- **Brand Watch delivery is replay-safe** (#803). Parent, target, and outbox
  state is committed transactionally; retry identifiers are deterministic; and
  failed deliveries remain persisted for controlled replay instead of being
  silently lost.

### Changed

- `query_ual` remains a deprecated, local compatibility tombstone: it still
  applies validation and authorization gates, returns `query_ual_deprecated`,
  and never proxies to M365. The three active M365 tools use the dedicated M365
  bearer and discriminated principal identity (#803).

### Operations

- Full rollout requires the documented distinct caller/validator secrets and
  `scripts/brand-audit/sql/0001_watch_webhook_outbox.sql` before the MCP
  producer is published. Deploy WHOIS and infrastructure-probe satellites
  first, and keep M365 tenant reads disabled until both sides of the capability
  pair are verified (#803).

## [3.67.0] - 2026-08-26

**Scoring-model change.** `SCORING_MODEL_VERSION` 1.13.0 → **1.14.0** and `@blackveil/dns-checks` 1.24.0 → **1.25.0** (`PARITY_CORPUS_VERSION` in lockstep). DNSSEC and DKIM results can move downward for the affected evidence shapes; the DMARC evidence correction is score-neutral. Full rationale is recorded in `src/lib/scoring-version.ts`.

### Fixed

- **DNSSEC no longer treats a resolver's AD flag as proof that an unsigned or broken zone validates** (#793). `AD=true` with neither DNSKEY nor DS now returns the canonical unsigned score of 60 instead of a 100-point "cryptographically verified" pass. A parent DS without a child DNSKEY is now an explicit broken chain with score 0. `controlPresent` requires AD + DNSKEY + DS, and source attribution reuses that canonical evidence rather than issuing a second, potentially inconsistent DNS read.
- **The bounded DKIM probe list now includes the measured `resend` selector** (#774). A weak key published there can no longer hide behind another sender's healthy key; detected legacy RSA receives the existing high-severity finding and penalty. Synthetic multi-sender coverage pins the aggregate result.
- **Explicit `p=none; sp=none` DMARC policies now emit subdomain evidence** (#789). The new informational finding is deliberately score-neutral relative to inherited `p=none`, but restores the evidence consumed by `simulate_attack_paths` so the most permissive subdomain posture is no longer silent.

### Changed

- **M365 tool descriptions now match the implemented seams** (#417, #759). `query_signins`, `get_ca_policies`, and `assess_coverage` are labelled live-capable but not production-verified and retain per-response `representative` semantics. `query_ual` remains sample-only while naming Microsoft Graph's Purview Audit Search API as the supported future live source; that asynchronous integration is not implemented yet.
- **Registry-drift remediation now points to the actual operator-run publish path** (#792). The tag workflow validates and creates the GitHub Release only; it does not publish to the MCP Registry. Drift issues now direct operators to `npm run publish:registry` from the exact release tag and require cache-busted verification.

### Known

- npm publication remains intentionally blocked pending replacement credentials (#719).
- Real-tenant production verification of the M365 live paths remains outstanding (#417), and `query_ual` still needs its asynchronous Purview integration (#759).

## [3.66.0] - 2026-08-26

**No scoring-model change.** `SCORING_MODEL_VERSION` is unchanged and `@blackveil/dns-checks` stays at **1.24.0** — no check, weight, threshold or grade band moves, and no domain is re-graded. `simulate_attack_paths` output does change: one path drops in severity, another starts firing where it never did.

### Fixed

- **`subdomain_takeover` no longer promotes a medium finding to a critical path** (#787). `severity` was hardcoded `critical` while `hasSubdomainTakeoverRisk` accepts `medium|high|critical`, and `overallRisk` is simply the most severe feasible path — so a single MEDIUM finding rendered the whole domain critical. Measured across 16 large AI providers: `openai.com`'s `[medium] Dangling CNAME operational drift` produced the only `critical` verdict in the entire run. A new `severityFrom` hook derives the emitted severity from the strongest supporting finding.
- **`subdomain_takeover` no longer asserts the target is "unclaimed"** (#787). That claims attacker-registrability. The measured CloudFront target returns NOERROR/NODATA on two independent public resolvers — genuinely dangling — but CloudFront distribution IDs are assigned by AWS and cannot be chosen, so it is not claimable. The scanner already encoded that distinction in the severity it assigned. Prerequisites are now derived from the observed evidence, with a non-empty fallback so no path is ever unreviewable.
- **`email_spoof_subdomain` fires again — it had fired for 0 of 16 domains** (#788). The condition was `!d.includes('sp=') && d.includes('p=none')`, but `check_dmarc`'s detail for a _missing_ subdomain policy reads _"No subdomain policy (sp=) specified. Subdomains inherit the "none" policy…"_ — `sp=` is present as a substring **precisely because the tag is absent**, so the clause could never match. It only ever fired by accident, via the unrelated `np=none` finding, which is what kept the #564 regression green. The discriminator is now the policy subdomains actually **inherit** (`reject` is fine, `none` is not), since both cases emit identical prose. `sp=quarantine` under `p=reject` deliberately does not match — weaker than parent, still enforcing.

### Known

- **Production may lag this fix.** #786 tracks the deployed worker predating the #782 fix; those CAA/XFO false positives persist in prod until a deploy lands.
- **#789 (open, unfixed):** `check_dmarc` emits no subdomain finding at all for `p=none` + `sp=none` — the most permissive DMARC possible — so #788's predicate has no evidence to match on such domains. The fix lands in the vendored scoring SSOT and would move grades, so it is filed for adjudication rather than patched here.

## [3.65.0] - 2026-08-24

**Scoring-model change.** `SCORING_MODEL_VERSION` 1.12.0 → **1.13.0** and `@blackveil/dns-checks` 1.23.0 → **1.24.0** (`PARITY_CORPUS_VERSION` in lockstep, #777). One new detection re-grades an **unmeasured** population downward; everything else is measurement-integrity hardening that moves no score any production scan produces. Full rationale: the 1.13.0 history entry in `src/lib/scoring-version.ts`.

### Changed

- **DMARC `pct=`/`ri=` tokens parse strictly per RFC 7489 §6.3 ABNF** (#775). `parseInt` prefix-parsing accepted `pct=100%` / `pct=100abc` as a valid 100 and `ri=86400x` as a valid 86400 — no finding, though §6.6.3 has receivers discard syntactically invalid records. Malformed tokens now draw the EXISTING `medium` invalid-value finding (−15). Downward only, one medium per malformed tag; affected population unmeasured (plausibly small, not claimed zero). `pct=050` stays ABNF-valid.

### Fixed

- **The critical-gap ceiling can no longer be armed by an unmeasured check** (#775). `buildGenericContext` populated `missingControls` from ALL results — the only sibling map without the `isCheckMeasured` gate — and the 64-point ceiling never consulted `transientFailures`, so an errored check whose synthetic finding text matched `MISSING_CONTROL_REGEX` would cap a scan for a category the same scan excluded as inconclusive. Latent only by accident of today's error strings (`buildDnsErrorResult` passes upstream DNS error text through verbatim). Fixed at the population site + a transient-wins guard at the ceiling for direct `computeGenericScore` callers; pinned with a measured-check control case.
- **`scoreIndicatesMissingControl` takes confidence through the validated declared-then-infer read** (#775). An out-of-union declared `confidence` (unvalidated cache re-read) previously disarmed zeroing silently via a bare cast; garbage now behaves like no declaration.
- **The DMARC no-record finding declares `missingControl: true`** like its multiple-record and missing-`p=` siblings (#775). Behaviour-neutral — the prose already zeroed (pinned by the missing-control-intent audit); the flag makes the intent survive a reword.
- **`SCORING_CONFIG` silent-inert gaps now warn** (#775, advisory only — the resolved config never changes): typo'd profile names or category keys inside `profileWeights`/`baselineFailureRates` are named instead of merging into nothing; fractional `tierSplit`s no longer fail IEEE 754 strict equality (epsilon) and rejections say so; misordered `grades` thresholds fall back to defaults with a warning instead of first-match-wins band scrambling.

### Docs

- **CLAUDE.md trimmed 66KB → 30KB** (#776): operational depth (binding notes, CI/deploy history, analytics layouts, the subrequest-ceiling incident) moved verbatim to the new `bv-mcp-operations` skill; every incident-earned gotcha kept inline or pointed.
- `generic.ts` provider-modifier docs corrected (clamped ±2, never applied to the score); hardening-tier all-transient asymmetry documented as a deliberate open operator item; rotted `(sum=N)` checksums dropped from `PROFILE_WEIGHTS`.

### Cross-repo

- bv-web-prod re-vendored `@blackveil/dns-checks` 1.22.0 → 1.24.0 (bv-web-prod #2348) with all four version locks moved and parity/vendor contracts + preflight green.

## [3.64.0] - 2026-08-23

**No scoring-model change.** `SCORING_MODEL_VERSION` is unchanged and `@blackveil/dns-checks` stays at **1.23.0** — no check, weight, threshold or grade band moves, and no domain is re-graded. This is operator alerting only; no scan output changes.

### Fixed

- **The error-rate alert no longer pages `critical` on a single probe call.** The `anomalies` lane computed a percentage over whatever the 15m window happened to hold, guarded only by `total_calls > 0`. At the measured traffic (~11 tool calls/hour) that window holds ~3 calls, so one error is 33% and a lone call is 100% — both past `errorThreshold * 2`, hence `critical`. Live off the alert board: `Error rate 100.0% / error_count: 1 / total_calls: 1`, `50.0% over 2`, `45.5% over 11`. The lane now abstains below `ALERT_MIN_ERROR_SAMPLES` (default **20**, derived rather than round: at the 5% ceiling it is the smallest denominator at which one error cannot trip the alert, since 1/20 = 5.0% is not > 5%) and logs the abstention at `info` so a permanently-quiet lane stays greppable. This is the same floor the latency lane gained in #729 and that `queryErrorRate` already carried as `HAVING total > 10`; the alerting error lane was the one rate estimator with no denominator guard at all.
- **The alert judges real errors instead of counting fuzz traffic as an outage.** `error_pct` conflates pre-dispatch arg-validation rejections (`blob4='none'` — the request never reached a tool) with errors from tools that actually executed. `queryErrorRate` split those apart precisely because that floor of probe traffic inflated low-volume tools (`check_mx` read ~16% but was ~0% real failures) — but the query that PAGES kept reading the conflated column. `queryRecentAnomalies` now emits `input_error_count` / `real_error_count` / `real_error_pct`, and the lane thresholds on `real_error_pct`. The `p95_ms: 0` on both 100% alerts is the fingerprint of exactly this: no tool work ran. A row without the split falls back to the conflated value rather than reading 0%, so an older reader over-reports rather than hiding an outage.
- **The alert title now carries its own denominator** — `Error rate 45.5% — 5 of 11 calls` rather than `Error rate 45.5%`. The reader sees the title first, and every alert on the reported board omitted the sample size from it. The suppressed `input_error_count` is reported in the metrics block so an operator comparing against a raw Analytics Engine query can reconcile the two numbers.

### Notes

- Abstaining deliberately makes the lane quiet on a low-traffic deploy. That is the correct trade rather than a coverage gap: below the floor a "100% error rate" is genuinely indistinguishable from one bad probe, so no threshold separates them. Low-volume incidents stay covered by the lanes that alert on **absolute counts** (tail exceptions, binding degradation, queue failures — all threshold 1), which do not depend on rate inference. Rate detectors abstain; count detectors cover.

### Changed

- **Advertised tool counts are generated, not hand-written** (#767). `npm run generate:tool-surface` derives `PUBLIC_TOOL_COUNT` from `TOOL_DEFS − INTERNAL_ONLY_TOOLS` and rewrites all 13 count tokens across README, `docs/github-settings.md`, the VS Code extension, `server.json` and `smithery.yaml`; `npm run check:tool-surface` fails CI on drift, and each token is now pinned individually (the old `.toContain` assertions were satisfied by any one occurrence while the others rotted). `EXPECTED_TOOL_COUNT` stays manual by design — it is the human-acknowledgement gate.
- **`npm version <X.Y.Z>` now syncs every release surface** (#767). A `version` lifecycle hook rewrites `server.json` (targeted regex — never a JSON round-trip, which broke the 3.40.0–3.42.0 release gates) and the `CHANGELOG.md` heading, staging both into the release commit.
- **Registry drift is detected instead of discovered** (#767, #768). A 12-hourly workflow compares live `serverInfo.version` against the MCP Registry: registry-behind opens a tracking issue and escalates only if it survives a full cycle; registry-ahead (the unsafe direction) fails immediately. Detection only — it never publishes. Proven end-to-end in production: opened issue #769 on real drift, closed it after the 3.63.0 registry publish.

### Fixed

- **`resources/read` no longer advertises tools the public surface does not serve** (#767). `src/handlers/resources.ts` derived its counts from `TOOLS.length` (81) rather than the public surface (76), so the served resource text disagreed with `tools/list`. It now filters `INTERNAL_ONLY_TOOLS` like every other public surface, and the two hardcoded "18 scan categories" strings derive from `scanIncluded`.

## [3.63.0] - 2026-08-21

**No scoring-model change.** `SCORING_MODEL_VERSION` is unchanged — no check, weight, threshold or grade band moves, and no domain is re-graded. `@blackveil/dns-checks` stays at **1.23.0** (untouched this release).

### Changed

- **The four `identity_secops` tools are withdrawn from the public catalog** (#764). `query_signins`, `query_ual`, `get_ca_policies` and `assess_coverage` join `INTERNAL_ONLY_TOOLS`: they no longer appear in `tools/list`, and a public `tools/call` returns the same unknown-tool result a typo produces. The advertised public tool count drops **80 → 76** (README, `server.json`, `smithery.yaml`, `docs/github-settings.md`, the VS Code extension); every audit formula is `TOOL_DEFS.length − INTERNAL_ONLY_TOOLS.size`, so the count tripwires updated themselves. They remain registered in `TOOL_DEFS` **deliberately** — the auth gate, the Layer-2 no-principal reject and the M365 seam contracts are all derived from the registry, so deleting the entries would delete those tripwires with them; re-listing is the exact inverse of this diff.
- ⚠️ **The internal-only gate shadows the `AUTH_REQUIRED_TOOLS` 401 path.** It short-circuits in `handleToolsCall` _before_ tier branching, so an unauthenticated public caller now receives the unknown-tool result rather than a `401`. The auth gate itself is intact and still pinned — it simply can no longer be exercised through the public path. The resulting property is strictly stronger: the M365 proxy is unreachable from the public surface at **any** privilege level (asserted with a proxy actually bound, so "never reached" is measured rather than vacuous), and every tier receives a **byte-identical** response, so an unprivileged caller cannot infer that the tools exist. A new invariant pins `AUTH_REQUIRED_TOOLS ⊆ INTERNAL_ONLY_TOOLS`, so a tool can never be re-listed without its auth gate coming back with it. The Layer-2 registry tests (no-principal reject, `keyHash` forwarding) are untouched and still pass.

## [3.62.0] - 2026-08-21

**No scoring-model change.** `SCORING_MODEL_VERSION` is unchanged — no check, weight, threshold or grade band moves, and no domain is re-graded. `@blackveil/dns-checks` stays at **1.23.0** (untouched this release).

### Changed

- **Client-tenant reads are now disabled by default (fail-closed).** The four `identity_secops` tools (`query_signins`, `query_ual`, `get_ca_policies`, `assess_coverage`) are the only tools that reach into a customer's Microsoft 365 / Entra tenant. They now require the Worker var `M365_TENANT_READS_ENABLED = "true"`; absent it, `m365ProxyBindings()` returns `{}` and neither the `BV_WEB` proxy nor `BV_WEB_INTERNAL_KEY` is wired into runtime options at any of the three call sites (`/mcp`, `/internal/tools/*`, service binding). Every path therefore returns the already-documented `{ unprovisioned: true }` degradation — **no new response shape and no new error class**. The withdrawal is by _not wiring_, not by a refusal branch, so a tenant read is unreachable rather than merely refused, and the binding and its bearer can never be half-wired (a bearer without a proxy would hand a trusted credential to a disabled path). bv-mcp holds no tenant credential of its own — no `M365_TOKEN_KEY`, no refresh tokens — it only proxies, so this closes the entire tenant-auth surface from this repo. The bv-recon and brand-tier bindings authenticate to **our own** infrastructure, not a customer tenant, and are deliberately untouched. Existing auth-gate and seam tests (89 across 6 files) are unchanged and still pass: the capability is removed without weakening a control. Marked `feat!` for the behaviour change; released as a **minor** because no tool is removed from `TOOL_DEFS`, no schema or wire shape changes, and the resulting response is a path the contract already documented. (#762)

### Fixed

- **Sample-only M365 tool descriptions now lead with the disclosure.** `query_signins`, `query_ual` and `assess_coverage` mentioned `representative: true` only after the binding boilerplate, so a client choosing a tool saw the capability first and the caveat last. Each now opens with `SAMPLE DATA ONLY — … must NOT be used to investigate a real incident`. `get_ca_policies` deliberately does **not** carry that prefix — it has a live Graph path and a blanket sample-only label would be the same untruth inverted; a contract test pins both directions. (#417, #760)

## [3.61.0] - 2026-08-21

**No scoring-model change.** `SCORING_MODEL_VERSION` is unchanged — no check, weight, threshold or grade band moves, and no domain is re-graded. `@blackveil/dns-checks` stays at **1.23.0** (untouched this release).

### Added

- **`X-API-Key` header authentication** (#747). An API key may now be supplied as `X-API-Key: <key>` in addition to `Authorization: Bearer <key>` and the deprecated `?api_key=` query parameter. Precedence is **Bearer → `X-API-Key` → `?api_key=`**; when a Bearer token is present the header is ignored outright rather than re-validated. The header is deliberately **not** governed by `REJECT_QUERY_API_KEY`, which exists to stop keys leaking into request logs via the query string — a header does not have that exposure. Keys resolve through the same `resolveTier()` path, so `keyHash`-derived quota and concurrency are unchanged. `X-API-Key` was added to the CORS `allowHeaders` list.

### Fixed

- **The Certspotter failover in `discover_subdomains` could never run** (#738). `queryDirectSources()` refuses to _start_ a source it cannot finish (`hasBudgetFor()` is all-or-nothing), and crt.sh's hardcoded `CT_SOURCE_TIMEOUT_MS = 10_000` left exactly `24_000 − 10_000 = 14_000`ms — precisely `CERTSPOTTER_TIMEOUT_MS`. Any non-zero elapsed time therefore put the budget below the threshold and the fallback was skipped on every real call, reporting `certspotter: not-consulted`. `CT_SOURCE_TIMEOUT_MS` is now **derived** as `DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS − CERTSPOTTER_TIMEOUT_MS − CT_FAILOVER_HEADROOM_MS` (= 8_000), with the new exported `CT_FAILOVER_HEADROOM_MS = 2_000` reserving room for the handover. The sync budget and the Certspotter timeout are unchanged.
- **Discovery timeout guidance misattributed its measurements** (#738). The prose named a scan-level knob for a source bound by `CT_SOURCE_TIMEOUT_MS`, and said "not configured in this deployment" of a source that had merely been skipped for budget. crt.sh and Certspotter now each carry the knob that actually binds them, "not configured" is said only of `certstream`, an unconsulted Certspotter is reported as the budget outcome it is, and `was`/`were` agreement is fixed.

## [3.60.0] - 2026-08-21

**No scoring-model change.** `SCORING_MODEL_VERSION` is unchanged — no check, weight, threshold or grade band moves, and no domain is re-graded. `@blackveil/dns-checks` goes to **1.23.0** for new exports only (additive; no existing export changes shape).

### Fixed

- **The robots gate now records which branch decided a scan.** `withRobotsGate` fails open when `robots.txt` is unreachable or times out, so a scan of the same domain could be scored from a real policy read or from a guess with nothing in the result to tell them apart — reproducibility silently depended on the target's uptime during a 3s window. An opt-in `onRobotsResolution` callback now reports every branch (`allowed` / `disallowed` / `no_policy` / `unreachable` / `timeout`) plus `failOpen`, and `check_ssl` and `check_http_security` stamp it at `CheckResult.metadata.robotsResolution`. **The fail-open policy itself is unchanged** and no finding is added, removed or reweighted — this is metadata only, so no score can move. `CheckStatus` is deliberately NOT widened: two bv-web-prod consumers switch exhaustively over that union. (#745)
- **A scan abstention is now self-describing instead of prose-only**, so a downstream consumer can tell "we were asked not to scan" from "we scanned and found nothing" without parsing English. (#743)
- **A blanket `User-agent: *` block is no longer reported as naming our scanner.** The attribution said the target had specifically disallowed us when it had simply disallowed everyone. (#742)
- **Rate limits: a new tool can no longer inherit the partner-tier daily limit silently.** `TOOL_DEFS` entries without an explicit per-tool limit fell through to the flat partner default with nothing recording that as a decision. An explicit `INTENTIONALLY_PARTNER_FLAT_TOOLS` set plus audit assertions now force the choice to be made and written down. **No limit value changed** — this is a guard, not a re-tuning. (#746)
- **`npm test` no longer depends on a masked Node-compat injection.** Nine audit suites that shell out with Node built-ins were being collected into the Workers pool, which only worked because `@cloudflare/vitest-pool-workers` < 0.21.2 injected `nodejs_compat_v2` unconditionally; 0.21.2+ resolves Node compat from `wrangler.jsonc` and correctly refused them. Vitest now runs two projects (`workers` + `node`) off a shared file list. No audit was weakened, skipped or deleted, and `src/` is untouched. (#711, #752)
- **Local pushes are no longer blocked by GitHub's own squash-merge trailers.** GitHub writes bot sign-off and co-author trailers into every squash merge it performs server-side, where local hooks never run; those messages then reached the push-range scanner the first time a branch merged `main` and failed the push under the `real-email` rule for history the developer did not author. The allowlist is exact-address plus GitHub's noreply co-author domain — **not** the `github.com` domain, so a genuine address in source is still flagged.

### Changed

- **npm and MCP Registry publishing are no longer gated off.** Both jobs carried `if: false` since an `NPM_TOKEN` rotation and reported `skipped`, which is GREEN — so npm rotted undetected: `blackveil-dns` sat at **2.13.0** and `@blackveil/dns-checks` at **1.3.12** against a repo at 3.59.0 / 1.22.0. Both now fail loudly on a missing or non-authenticating token, skip a version already published (re-run safe), and verify against `registry.npmjs.org` afterwards. ⚠️ **A tagged release will fail its npm job until a live `NPM_TOKEN` with publish rights to both packages is set in the `production` environment** — intended: loud beats silent. (#719)

## [3.59.0] - 2026-08-21

**No scoring-model change.** `SCORING_MODEL_VERSION` and `@blackveil/dns-checks` are unchanged — no check, weight, threshold or grade band moves, and no domain is re-graded.

### Fixed

- **`discover_subdomains` no longer reports a Certificate Transparency source that was queried and FAILED as one that was never consulted.** The certstream fast path returned a bare `null` on any non-OK response or throw without recording an attempt, and coverage derives `notConsulted` as "known sources minus attempted" — so a hard source outage was indistinguishable from a source that was never asked, and the payload read `Not consulted on this call: certstream`. That inverts the guarantee the coverage record exists to provide, and it reads as a benign configuration note: an operator concludes the source is unconfigured when it is configured and broken. Failures are now recorded with their real outcome (`rate_limited` / `timeout` / `http_error` / `error`), and `notConsulted` again means only what it says. When `/enumerate` and `/sans` fail differently the more actionable outcome wins, so a 429 is never masked by a later generic error. (#738)

### Added

- **Optional `CERTSPOTTER_TOKEN` — the Certspotter CT source can now authenticate.** It was queried unauthenticated, on a per-IP, per-hour free quota that a batch sweep exhausts (`HTTP 429 rate_limited`). Set the secret to raise that ceiling. **Optional and fail-soft:** absent → unauthenticated and fully functional, so no existing deployment changes behaviour and no self-host is required to obtain a key. The token is sent only to Certspotter, never to another CT source.
  ⚠️ **This raises rate limits ONLY — not the per-query timeout.** SSLMate's free tier still cuts a query at 15 seconds, so enumerating a very large estate continues to return `HTTP 504 {"code":"timeout"}` whether authenticated or not. That limit is a property of the tier, not of this client, and only a paid tier's longer timeout changes it.

## [3.58.0] - 2026-08-21

**No scoring-model change.** `SCORING_MODEL_VERSION` and `@blackveil/dns-checks` are unchanged — no check, weight, threshold or grade band moves, and no domain is re-graded.

⚠️ **`brand_discovery` can now report as UNMEASURED where it previously reported a passing score.** This is the intended correction, not a regression: a sweep that lost its primary certificate signal is excluded from scoring instead of scored on a partial view. A caller enforcing a minimum grade in CI may newly see `brand_discovery` excluded during an upstream Certificate Transparency outage — previously such a sweep silently returned a high score.

### Fixed

- **`brand_discovery` scored a PARTIAL signal failure as a pass (#734).** #670's unmeasured gate keyed on `signals.every(...)`, so it fired only when EVERY signal failed. A run that lost the primary certificate channel while secondary signals answered fell through to normal scoring — where the score derives from how many candidates surfaced, so a crippled sweep outscored a healthy one. Measured against production 2026-08-21: seed `meta.com` with `san: error` plus four degraded signals surfaced **1 of at least 152** real Meta apexes (0.7%) and returned `passed: true, score: 95`, while a healthy `facebook.com` sweep surfacing 27 returned `passed: false, score: 0` — the score moved inversely to measurement success. Ground truth for the 152 was established independently of the tool, via in-bailiwick NS delegation to Meta's own nameservers. Adds `PRIMARY_DISCOVERY_SIGNALS` (`san`, `san_recursive`) and excludes the category from scoring when any of them could not complete. Candidate findings are deliberately **retained** — what the surviving signals found is still useful, and discarding it would trade one wrong answer for another. Same false-green family as #662/#670/#638.

- **The total-CT-failure banner told every caller to "retry shortly" (#735).** Correct for an upstream outage, misleading for a timeout. The banner now splits its guidance by per-source outcome, and reports `notConsulted` separately — a source that was never asked is not a source that failed, and folding the two together implied three sources were tried when only two were.

- **HTTP 429 from a CT source was indistinguishable from any other upstream error (#735).** 429 was handled nowhere and fell into the generic `!response.ok` → `http_error` branch, so the tool would advise a retry — which extends the lockout on a quota **shared with the next domain scanned**, turning one slow domain into a sweep-wide outage. Measured: after Certspotter 504s on a large estate it 429s the same unauthenticated caller, and the lockout outlived a 75-second wait. Adds `rate_limited` as a distinct `CtSourceOutcome` with back-off guidance; a control test keeps 503 on the retry path.

  Not fixed, because measurement ruled it out: pagination. It already exists (#573/#577) and does not apply — the failure is on page 1, which has no cursor, and `limit=10`, `limit=100` and `after=0` were each measured returning the same HTTP 504. Nor is it a simple size threshold: `facebook.com`, a larger estate, answers in 1.45s. A narrowing fallback (dropping `include_subdomains`) does make `meta.com` answer, and is deliberately not shipped — it yields two unique names whose only subdomain is the wildcard. The residual is an upstream capability limit, not a defect here.

## [3.57.0] - 2026-08-21

**No scoring-model change.** This release touches operator alerting only — no check, finding, weight or grade moves. `SCORING_MODEL_VERSION` and `@blackveil/dns-checks` are unchanged, so cached scans are NOT invalidated and no domain is re-graded.

### Fixed

- **The `P95 latency` cron alert paged `critical` for behaviour working exactly as designed** (#729). A live example: `P95 latency 22612ms (last 15m)`, `total_calls: 35`, severity **critical** — nothing was wrong. Three independent defects compounded, so fixing any one alone would have left it firing.
  1. **No volume floor.** The only guard was `total_calls > 0`. At the measured rate (~11 tool calls/hour) a 15m window holds ~3 calls, and `quantileExactWeighted(0.95)` over a handful of samples converges on the **maximum** — the alert was reporting the slowest single call in the window and labelling it a percentile.
  2. **No workload class.** Enumeration tools were pooled with `scan_domain` against one 10s ceiling. Measured over 7 days against the live dataset, **exactly four** tools have a p95 above 10s: `discover_brand_domains` (25,715ms), `batch_scan` (25,000ms — its own documented `budgetMs` is 25s), `compare_domains` (22,612ms, the tool behind the reported page) and `discover_subdomains` (11,711ms). `discover_brand_domains` could not run without paging **critical**, because 25,715 > 10,000 × 2.
  3. **Threshold below the design envelope.** `scan_domain` is ~90% of interactive volume (6,124 of 6,762 calls) and is built to run to a 15s `SCAN_TIMEOUT_MS`; its measured p95 is 9,059ms, ~10% under the old 10s ceiling, so ordinary upper-normal scan latency was one blip from paging.

  Latency now leaves the 15m `anomalies` lane for its own lane with its own 6h window and per-class ceilings — interactive 15s (= `SCAN_TIMEOUT_MS`, so the ceiling derives from the dominant tool's own budget rather than a round number), batch 30s. `p95_ms` remains on the error-rate payload as context: removing the alert must not remove the datum.

  Verified against live Analytics Engine with the new query rather than reasoned about: over 7 days batch p95 = 25,000 and interactive p95 = 8,952, both under their new ceilings; over the last 6h, interactive p95 = 3,579 across 28 calls. The lane goes quiet without going dead.

  The lane evaluates only on a **non-overlapping window boundary**. A 6h lookback read every 15m would re-report the same slow window up to 24 times — one true finding becoming 24 pages, this same failure with the sign flipped. The trade-off is explicit: a missed cron tick skips that window entirely, which for a trend alert is the right way to be wrong.

  Below `ALERT_MIN_LATENCY_SAMPLES` the lane **abstains and logs** rather than paging on a percentile it cannot support — logged, so a permanently-quiet lane stays greppable instead of indistinguishable from a healthy one. An unrecognised workload class inherits the **stricter** ceiling, so an unmapped tool can never quietly buy itself a 30s allowance.

- **A whole-pipeline alerting outage could be downgraded to a warning.** The `LANE_COUNT = 5` constant is replaced by a counter of lanes actually attempted. Because the new latency lane runs only on a window boundary, a hardcoded total would have reported a genuine 5-of-5 outage as "5 of 6 degraded" and lost the single loud page. Counting also removes the bump-me-when-you-add-a-lane drift hazard the constant carried.

### Changed

- `ALERT_P95_THRESHOLD` moves `10000` → `15000` in `wrangler.jsonc`, and three knobs are added: `ALERT_BATCH_P95_THRESHOLD` (30000), `ALERT_LATENCY_LOOKBACK_MINUTES` (360) and `ALERT_MIN_LATENCY_SAMPLES` (20). These are public vars, not secrets — they ship with the deploy and need no environment provisioning.

- `queryLatencyByWorkloadClass` **defaults** its tool list from `LONG_RUNNING_TOOLS` rather than requiring it. Not ergonomics: `analytics-queries-ae-dialect.spec.ts` calls every exported builder with a single argument, so a required parameter would have made this the one builder whose SQL that audit never dialect-checked.

- A `CLAUDE.md` count that was **already stale before this release** is corrected: the webhook resolver was documented as wired into "all 4 alert-dispatch sites" while `scheduled.ts` holds 10. De-numeralized rather than re-numbered, since that count has now demonstrably drifted once.

## [3.56.0] - 2026-08-21

**This release DOES change scores.** One entry in this block — the lame-delegation escalation under _Changed_ — moves a severity, stamps a confidence and raises a per-profile importance, and it lowers the grade of an affected domain: measured **97 (A+) → 82 (B+)**. Everything else here remains score-neutral and is proven so: the CAA-parameter and cert-validity-window additions emit nothing scored, the BIMI corrections are prose-only with the `bimi` category pinned byte-identical, and the `compare_baseline` fix touches a reporting surface the scorer does not read. `recordPresent`/`controlPresent` likewise remain score-neutral by construction; nothing in the scoring path reads them.

⚠️ **`SCORING_MODEL_VERSION` moves `1.10.0` → `1.11.0` → `1.12.0`** across this block, as its own doctrine requires for any change that alters scores or grades. 1.11.0 is the lame-delegation escalation (scores DOWN for measurably-hijackable domains); 1.12.0 is the prose-hazard fix below (scores UP, correcting a live defect). The header of this block previously read "**No scoring-model change.**", which was true while every entry in it was score-neutral; it is corrected above rather than left to contradict the entries beneath it. Per-version rationale is recorded in `src/lib/scoring-version.ts` alongside the constant.

⚠️ `@blackveil/dns-checks` moves **1.19.0 → 1.20.0 → 1.21.0 → 1.22.0** across this block: 1.20.0 carries the score-neutral CAA/BIMI/cert work, 1.21.0 the score-changing escalation, 1.22.0 the prose-hazard fix. `PARITY_CORPUS_VERSION` moves in lockstep with each as the version-lock contract requires.

⚠️ `PARITY_CORPUS_VERSION` is folded into every scan cache key (`src/lib/cache.ts`), so this bump invalidates cached scans on deploy and the first post-deploy wave runs cold. Expected, not a regression.

⚠️ 1.20.0 is taken rather than folding into 1.19.0 because 1.19.0 is **released** (v3.53.0–v3.55.0). Adding content to it would recreate the trap #701 recorded: a version whose contents differ from the same version elsewhere.

⚠️ 1.21.0 is likewise taken rather than folding into 1.20.0. 1.20.0 is already referenced as a settled, score-neutral content set; quietly making that same number score-changing is the same trap one step later. The two are kept distinct so a consumer can tell from the version alone whether a scan's scores moved.

### Added

- **`missing-control-intent.audit.test.ts`** — a structural guard replacing the per-site prose comments that failed to prevent the defect above. It enumerates all 235 `createFinding` sites from source and classifies each through the **real exported gate** (never a copy, so it cannot drift), failing in **both** directions: an unlisted site that zeroes a category, and a listed site that _stops_ zeroing. Seven planted positive controls prove it can actually fail, including one that arms only through an interpolated hole. Blind spots (12 sites with runtime severity/title expressions; 34 more that would zero on a single severity bump) are declared in-file and warned at runtime rather than left implicit.

  Its first run surfaced four unlisted zeroers — the RFC 8461 conformance findings in `checks/mta-sts-analysis.ts` ("MTA-STS policy missing mode", "…missing max_age", "…missing MX entries", "…missing or invalid version"). Measured: each scores its category **0/failed** at `high`; suppress the zeroing and each scores **85/passed**. They are now listed with reasons, **ratifying** the invariant `test/check-mta-sts.spec.ts` already pins ("DEPLOYED-BUT-BROKEN policy still penalises confidently" — score < 60, `passed` false), not changing it. Unlike the interpolation sites these zero on **authored** prose, so the redaction fix below cannot reach them and a reword would silently un-zero them — which is exactly what the register's second direction now catches. Whether a partial deployment should instead be graded above outright absence (85) is a live scoring-model question and is deliberately **left unadjudicated here**.

- **CAA records are now parsed for their RFC 8657 parameters** — `accounturi` (pins issuance to one ACME account) and `validationmethods` (restricts which ACME challenge types a CA may use) — plus the RFC 9495 `issuemail` tag, which was not tracked at all. These are the controls that stop an attacker who can pass domain validation from obtaining a certificate anyway, and they are the strongest CAA hardening available today. New exports `parseCaaParameters` / `CaaParameters`; `summarizeCaaTags` gains `hasIssuemail`.

  **Score-neutral and reporting-only, deliberately.** A domain publishing these parameters gains an `info` finding (penalty 0); a domain publishing none gains nothing. Absence is NOT a defect — penalising it would fail the great majority of domains that publish CAA at all. A test asserts the `caa` category score is byte-identical with and without parameters present, and a mutation check (flipping the finding `info`→`low`) proves that assertion discriminates rather than passing tautologically.

  This **partially** reverses a dated deliberate exclusion in `caa-analysis.ts`, which held that RFC 8657 pinning should not be evaluated until CA processing becomes mandatory on **2027-03-15**. That date has not arrived, and the exclusion's reasoning is respected: nothing here is scored, which is what the note actually deferred. What changed is that publishing these bindings is the action a domain owner must take _before_ the deadline for the binding to be honoured when it starts being enforced — a scanner silent until then reports the gap only once it is too late to have closed it in advance. The note is rewritten in place to record the reversal and its scope.

- **`assessValidityWindow` in the cert module** — computes a certificate's validity window in days from `notBefore`/`notAfter` and bands it against the CA/Browser Forum SC-081 maximum lifetime, in force since **2026-03-15**: `exemplary` (≤47d) · `automated` (≤100d) · `compliant` (≤200d) · `legacy` (>200d issued _before_ the cap took force — legitimate, not flagged) · `anomaly` (>200d issued _under_ the cap) · `invalid` (`notAfter ≤ notBefore`) · `unknown` (a date was missing).

  The `legacy`/`anomaly` split is the whole point: without it the assessment merely flags every older certificate. A mutation check confirms it — replacing the discriminator with a naive "flag everything >200d" turns the before-the-cap case red while the after-the-cap case stays green.

  `unknown` is a distinct member of the same string-literal union, never a boolean and never a default pass, per the repo rule that an unmeasured signal gets an explicit not-assessed member (a `boolean` would compile UNKNOWN silently into `false` — an affirmative safety claim from zero evidence). When `unknown` is returned, `days` is `null`, so no numeric comparison can read it as compliant either. The effective date is an injected parameter, mirroring `assessExpiry(notAfter, nowSeconds)`; **no wall clock is read inside the module**, so parity fixtures stay deterministic.

  Remains **additive and non-scoring**, inside the boundary `src/cert/index.ts` states in code: nothing here emits a `Finding` or influences `computeProfileAwareScanScore`. Reachable via the existing `@blackveil/dns-checks/cert` subpath.

### Changed

- **A lame delegation whose dead nameserver is actually claimable is now `critical` with a declared `verified` confidence, was `high`.** A partially lame delegation — the domain publishes NS records and some of those nameservers do not answer for the zone — is the Sitting Ducks hijack precondition. **This is the one score-changing entry in this release.**

  **Severity alone would have changed nothing.** `verifiedCriticalCount` counts findings that are BOTH `critical` AND `verified`, and `inferFindingConfidence` returns `verified` only from an explicit `metadata.confidence`. An unstamped finding infers `deterministic`, so a bare `high`→`critical` bump is invisible to the scorer. The escalation is therefore severity **plus** a declared confidence — and only where claimability was actually measured.

  **Claimability is measured, never assumed.** A dead nameserver is hijackable only if its registrable base domain is unregistered, so that an attacker can register it and become authoritative. Both gates are required before a query is spent: the probe outcome is `no_address` AND both A and AAAA returned RCODE 3 (NXDOMAIN), and the verdict is `partial`. SERVFAIL/REFUSED/NODATA never qualify — a resolver failure is not a measurement, and a NODATA host exists, so its base is registered by definition. Not-claimable lameness keeps `deterministic` confidence and prose that does not assert hijackability, and a thrown probe yields "not claimable", so failure to measure can never manufacture a claim. Total-lame zones are untouched and still route to the inconclusive path. Cost is one NS lookup per distinct nameserver base domain, deduped and capped at 4; healthy, total-lame and indeterminate zones cost zero extra.

  **Measured score effect: 97 (A+) → 82 (B+)** on a `mail_enabled` roster with `dmarc` degraded to 75 — exactly the −15 critical penalty, with the `ns` category at **60 in both arms**. No grade ceiling is involved: the 64-point ceiling reads only `criticalCategories ∩ missingControls`, and this finding sets no missing control.

  **`ns` importance moves 2 → 3 in `mail_enabled` and `enterprise_mail` only.** `web_only` and `non_mail` were already 3, `minimal` is 1 and `authoritative_dns_infra` is 15 — a flat package-wide "2→3" would have double-bumped two profiles.

  **Measured prevalence: 130 domains of 94,826 scanned, 0.137%**, all currently `high`/`open`, observed 2026-08-04..2026-08-19 on the **dns-recon scan lane**. That is a lane figure and explicitly **not** a corpus-wide rate: the GSI corpus cannot answer this at all, because its D1 rows carry score and adoption bits only and corpus findings are forked to R2, never to D1.

  The finding **title is deliberately unchanged** (reformatted only): downstream, `finding_code` is a slug of the title and the row id hashes `entity_id|check_category|finding_code`, so rewording it would reset `first_seen` on all 130 existing rows. Severity may move freely; the title may not.

  The claimable-provider fingerprint is **deliberately not implemented**. That case has the NS host resolving normally at a self-service provider, which this probe shape cannot observe, and a vendor-name match would assert hijackability from a string rather than from evidence — the exact over-claim the claimability split exists to prevent. `claimabilityBasis: 'base_domain_unregistered'` is carried in metadata so a genuine second basis can slot in later.

### Fixed

- 🚨 **A domain's own NAME could zero a scoring category and cap its grade.** `scoreIndicatesMissingControl` matched `MISSING_CONTROL_REGEX` against a finding's title **and detail**, and many findings interpolate the scanned domain, a nameserver host, an MX host or a policy URL into that detail. Any subject whose name contained `missing`, `required` or `not found` therefore had its category **zeroed** — and since `dnssec` is a critical category in all six profiles, its overall grade capped at the 64-point critical-gap ceiling.

  Verified live in production (`force_refresh`, no cache, 2026-08-20) on **byte-identical findings** — same title, same `high`, same `penaltyOverride: 40`, same confidence, same `controlPresent`/`recordPresent`, neither domain having DNSSEC: `github.com` → `dnssec` **60 / pass**; `missingkids.org` → `dnssec` **0 / fail**, with `scan_domain` returning **64 / grade D / "Enforcing (score-capped)"** and `critical: 0` while every other category was healthy. **50 domains in the 4,923,557-row GSI corpus were measured mis-scored this way** — all five databases queried and the matches live-rescanned, not inferred — and their public reports are reachable and indexable. That count is a floor: only the `dnssec` route was measured.

  The gate now tests a **subject-data-free projection** of the prose (`redactSubjectData`): URLs, email addresses and DNS-name-shaped tokens are redacted, plus an opt-in `metadata.subjectTerms` for values that are not structurally recognisable. The regex, its semantics for authored prose, and every emitted string are **unchanged** — only the gate's input moves, so authored prose still zeroes exactly as before (all four intended zeroers re-verified). Redaction substitutes `-` rather than emptiness, because emptying could splice prose halves together and _manufacture_ a match.

  ⚠️ **Not fully covered:** bare single-label runtime values (a DKIM selector, an SPF mechanism token, a raw upstream fetch-error phrase) are indistinguishable from prose and must be declared via `subjectTerms`; only the DMARC `p=` echo is declared here. `inferFindingConfidence` is still raw-prose driven and can be _disarmed_ the same way — same class, opposite direction.

- 🚨 **Quadratic ReDoS in the new redaction projection, on unbounded attacker-controlled prose.** `TRAILING_PUNCT` (`/[^\p{L}\p{N}_]+$/u`) is unanchored on the left, so on a long non-word run that does not reach the end of the token the engine retries from every start position and backtracks the whole run each time. The string is chosen by the scanned domain: `sanitizeDnsData` explicitly does **not** truncate `detail` (the 8,000-char clamp covers metadata only) and checks such as `check-svcb-https.ts:170` interpolate a raw DNS record value straight into it. Measured on one call, `AAAA` + N×`/` + `A`: **8KB → 37 ms, 16KB → 143 ms, 32KB → 560 ms, 64KB → 2,215 ms** of Worker CPU, against **0.008 ms** for `MISSING_CONTROL_REGEX` on the same input — a ~260,000× regression introduced by this release and reachable by anyone who can publish a DNS record. The token was always far too long to be a DNS name, so the work was pure waste: the `MAX_NAME_LENGTH` guard rejected it one line later.

  Replaced with a linear backwards scan of identical semantics (surrogate pairs stepped as single code points, so astral letters still terminate the run). Separately, `scoreIndicatesMissingControl` now evaluates the two cheap structural gates — severity, then confidence — **before** computing the projection; it previously redacted eagerly, so even an `info` finding paid the full cost. Regression tests assert non-quadratic scaling (a 4× input must not cost 16×) rather than a wall-clock threshold alone.

- **A declared `subjectTerms` entry can no longer dismantle a trigger word from the inside.** The minimum term length was 2. No `MISSING_CONTROL_REGEX` trigger is shorter than 6 characters, so a 2-3 character term cannot be the subject data being concealed — but a domain publishing `p=no` declared the term `no`, which stripped the `no` out of a `not found` in the same finding's prose and silently **disarmed** a genuine zeroing (measured: `"Record not found"` → `"Record -t found"`, gate `true` → `false`). The floor is now 4, matching the `core.length < 4` floor already applied to host/email tokens. The exposure is one-directional and the fix is sized to that: because redaction substitutes `-` rather than emptiness, it can never splice a new match into existence, only destroy one.

- **BIMI remediation advice no longer names a vendor that left the market, and no longer states a requirement that is false.** The guidance said "A Verified Mark Certificate (VMC) is required by Gmail and Apple Mail" and "Obtain a VMC from DigiCert or Entrust." Both halves were wrong: Gmail has displayed BIMI logos backed by the lower-cost **Common Mark Certificate** since 2024-09-24, and **Entrust stopped issuing VMCs on 2025-05-12**, its public-certificate business going to Sectigo. Customers were being told to buy a more expensive certificate than they need, from a company that no longer sells it. The replacement states both truths — Gmail accepts a VMC or a CMC; **Apple Mail accepts a VMC only** (still true, and kept).

- **A present `a=` tag is no longer reported as a VMC specifically.** A CMC publishes `a=` identically to a VMC and the check branches on presence alone, so the certificate type is not determinable from the URL without fetching it — which this check has no budget to do. The finding now describes neutral "mark certificate authority evidence" and says so explicitly.

  **Prose only, with zero score movement, proven not assumed:** the `bimi` category scores 95 with `a=` absent and 100 with `a=` present, identical before and after, with `passed` / `controlPresent` / `recordPresent` and severity pinned identical on both sides.

- **The same false purchasing advice is corrected on the three other surfaces that carried it**, since fixing only the check would have left the product's actual customer-facing voice wrong: the `explain_finding` remediation text (the primary place a customer is told what to buy), the `check_bimi` tool description shown to every LLM client, and the security-checks guide resource. Each had an existing copy-assertion test pattern in the repo, so each got a real failing test first rather than an untested edit.

- **CAA parameter parsing is bounded against hostile input.** CAA values arrive from DNS and are attacker-controlled for any domain an attacker owns, and the parameter collector deduplicated with a linear scan inside a loop while emitting an unbounded detail string into the MCP `structuredContent` channel. Measured at the realistic single-DoH-response ceiling (~64 KB): **116.85 ms and a 68,759-byte finding detail, now 1.09 ms and 591 bytes**; the pathological 200k-method case went from 20,199 ms / 2.7 MB to 15.96 ms / 734 bytes. Set-based dedupe plus explicit caps on retained methods, issuers, per-token length and total detail length, following the `MAX_*`-with-measured-basis convention already used in this package. Dedupe runs BEFORE the cap, so a policy repeating the same method on `issue` and `issuewild` is never mislabelled as truncated, and truncation is signalled in both the prose and the metadata rather than silently dropping data.

- **`compare_baseline` no longer reports PASS for a control that was never published.** It graded `require_dnssec` / `require_caa` / `require_mta_sts` on `CheckResult.passed`, which records whether a check PENALIZED the domain — not whether the control exists. All three categories deliberately decline to set `missingControl` on absence, so an absent control returned `passed: true` and the rule reported PASS. **A customer could set `require_dnssec: true` as a CI gate and have every unsigned domain in their portfolio pass it.**

  Same defect class as the `map_compliance` fix in 3.55.0, on a higher-stakes surface — `compare_baseline` is the tool customers wire into an enforcement gate, and 3.55.0 fixed only the reporting surface. Measured live on `davidhf.com` 2026-08-20: the same scan, at the same moment, was reported both ways — `map_compliance` returned NIST §5.1 DNSSEC **fail** and §5.2 CAA **fail**, while `compare_baseline` with `require_dnssec` + `require_caa` returned `passed: true` with an empty `violations` array.

- **An inapplicable rule is now reported as inconclusive, never as a pass.** `compare_baseline` had no applicability pass at all, so a naive presence rule would newly report a `require_mta_sts` violation against a `web_only` domain that accepts no mail — trading a false PASS for a false FAIL. Such rules now go to `inconclusiveRules` with `passed: null` and are excluded from `checkedRules`, plus a new labelled `notApplicableRules` subset so the prose can distinguish the two causes of abstention: "the scan could not measure this" and "this does not apply to this domain" are different statements, and a gate consumer must be able to tell them apart.

- **A registry-signed zone is still not failed on absence.** A ccTLD/registry-signed zone that validates while publishing no DNSKEY/DS of its own reports `recordPresent: false` + `controlPresent: true`; an affirmative `controlPresent` rebuts absence, so a genuinely protected zone never becomes a violation. Mutation-tested: removing the rebuttal turns exactly that test red.

### Notes

- The CAA parameter finding's detail was reworded to avoid `MISSING_CONTROL_REGEX`. That regex is matched against a finding's title AND detail, and a match at qualifying severity ZEROES the whole category instead of deducting — so incidental wording (`missing`, `required`, `not found`) in an unrelated finding is a latent scoring hazard armed by any future severity bump. The finding is `info` today, so nothing was live, but the same hazard was independently hit in a second workstream on the same day. A regression test now runs the real `scoreIndicatesMissingControl` over a severity-promoted copy of the finding, so a copy edit cannot silently re-arm it, and the emission site carries an explanatory comment matching the one already present at the "No CAA records" site.

- The satisfied-control and applicability predicates are now a single shared source (`src/lib/control-presence.ts`) reused by both `map_compliance` and `compare_baseline`, rather than each surface deriving its own. `isCategoryNonApplicable` is reused, not re-derived, so the two surfaces cannot drift on what "satisfied" and "applicable" mean. `map_compliance` behaviour is unchanged.
- `require_dmarc_enforce` is unaffected and keeps its own `dmarcEnforced()` predicate; `require_spf` / `require_dkim` / `require_dmarc` were never affected, since their absence produces sub-50 scores or sets `missingControl`.

- The same `MISSING_CONTROL_REGEX` hazard recorded above was independently hit by the lame-delegation escalation on the same day, which is why it is worth stating twice. The first draft of the not-claimable prose contained the word "missing"; `scoreIndicatesMissingControl` runs that regex over a finding's title AND detail, and a `critical` + `deterministic` match ZEROES the whole `ns` category — measured 60 → 0, a larger and more wrong move than the escalation itself, and invisible in the finding's metadata. Escalating to `critical` is precisely what armed it. Both prose variants are now pinned by a test asserting `scoreIndicatesMissingControl([f]) === false`.

- The new NS parity fixture's SOA timers are conventional, but were chosen to satisfy BOTH the SOA hygiene rules (`expire >= 604800`) and the repo-safety scanner, whose phone-number rule matches several otherwise-standard timer sets. Re-run `gitleaks protect --staged` if they are edited.

## [3.55.0] - 2026-08-19

**No scoring-model change.** `SCORING_MODEL_VERSION` stays 1.10.0 and `@blackveil/dns-checks` stays 1.19.0 — no weight, tier, grade band, severity penalty or profile rule moved, and no score changes. `recordPresent`/`controlPresent` are score-neutral by construction; only the `map_compliance` reporting surface reads them.

### Fixed

- **One failing analytics query no longer blinds every other alert.** `runAlertingChecks` ran all five AE queries inside a single `try`, so the first rejection aborted the whole check — the structural reason a malformed-SQL 422 in the _first_ query took down error-rate, p95, rate-limit surge, binding-degradation, queue-failure and fatal-exception alerting together for 610 consecutive ticks. Each query now runs in its own lane: a lane that throws is recorded and skipped, and the lanes after it still query, evaluate and dispatch. Partial failure sends a new `Alerting check degraded: N of 5 analytics queries failed` warning naming the failed lanes and their AE reasons; a total failure (every lane down — expired token, AE outage) still raises the single critical watchdog rather than fragmenting into five notices.
- **The scheduled alerting pipeline could never run: every Analytics Engine query was rejected with HTTP 422.** The AE SQL API accepts a _subset_ of ClickHouse, and the query builders used two constructs it does not implement — `CASE WHEN …` (`unsupported expression type`) and `GREATEST()` (`unknown function call`) — plus `COUNT(*)` (`COUNT() function must have 0 arguments`) in the shard-skew query. Because the whole check runs in one `try`, the first 422 aborted it, disabling **every** threshold alert (error rate, p95, rate-limit surge, binding degradation, queue failures, tail exceptions) and leaving only the watchdog, which paged `Alerting pipeline failure: analytics check could not run` every 15 minutes. Measured: 610 consecutive failures over the full 7-day observability retention window, and `git log -S` dates both constructs to the commit that introduced the builders — these queries never worked in production. Replaced with the AE-supported `if(cond, a, b)`, an `if(x > 0, x, 1)` divide-guard and `count()`; all 29 builders (58 argument shapes) now return 200 against the live prod dataset.
- The AE client discarded the response body on a non-2xx, so the operator page said only "could not run" — a malformed-SQL 422 was indistinguishable from an expired token, and the real cause had to be recovered by probing the live API by hand. `queryAnalyticsEngine` now includes the AE rejection reason in the thrown error (whitespace-collapsed, bounded to 300 chars), and the watchdog alert carries it as a `reason` metric.
- `map_compliance` no longer reports a control as PASS when the control's record was never published. It graded on `CheckResult.passed`, which records whether a check PENALIZED the domain rather than whether the control exists — so an absent-but-unpenalized control still read as compliant. Measured 2026-08-19: `davidhf.com` was reported **100% passing on both NIST 800-177 and PCI DSS 4.0** while the same scan raised a high-severity "DNSSEC not enabled" and a medium "No CAA records" against it; NIST §5.1 (DNSSEC Validation) and §5.2 (CAA) returned `pass` on every domain tested, signed or not, so neither control ever discriminated. Verdicts now additionally require that the check did not observe a definitive absence.
- A control whose mapped category the scan itself declared NOT APPLICABLE is now `not_assessed` rather than being failed on that absence. Without this, the presence rule above would newly report "NIST §4.4 MTA-STS — FAIL" against a `web_only` domain that accepts no mail — trading a false PASS for a false FAIL. Applicability is not re-derived: `isCategoryNonApplicable` (the single source `categoryScores` and `notApplicableCategories` both come from) is now exported and reused.
- `map_compliance` renders the same grade letter as every other surface. It passed `ScanScore.grade` — the engine's canonical NINE-band letter — straight through instead of the six-band display band, so the same domain at the same score read `B+` here and `B` in `scan_domain` (measured on `codewithbullet.com` at 82, and `davidhf.com` at 92 reporting `A+`, a band that requires ≥ 95 on the display scale). It now uses `displayGradeFor`, the display SSOT.

### Notes

- A zone that validates while publishing no DNSKEY/DS of its own — the registry/ccTLD-signed case `check-dnssec` documents as the legitimate `recordPresent: false` + `controlPresent: true` state — still passes §5.1. An affirmative `controlPresent` rebuts absence, so a protected zone is never reported as non-compliant.
- The `map_compliance` "healthy baseline" test fixture published no MX, DNSKEY/DS or TLSA while mocking every mail control. It only read as healthy because the mapper graded on `passed`; it now publishes the records it claims, so it exercises a genuinely compliant domain.

## [3.54.0] - 2026-08-19

**No scoring-model change.** `SCORING_MODEL_VERSION` stays 1.10.0 and `@blackveil/dns-checks` stays 1.19.0 — no weight, tier, grade band, severity penalty or profile rule moved. No score changes. The recon tools this release touches are all `scanIncluded: false`, so nothing here reaches a scored category; `test/audits/unmeasured-marker-scope.audit.test.ts` enforces that boundary.

### Fixed

- Recon poll tools no longer report "the upstream did not answer" when the upstream answered perfectly well. `callRecon*` collapsed absent-binding, 404, 401/403, 5xx, schema mismatch and thrown errors into a single `null`, so the OSINT and bucket-scan tools could not tell those apart and said so in a code comment rather than in the output. They now return a discriminated `ReconOutcome`, and an unknown or expired investigation/scan id is reported as exactly that — carrying a distinct `upstreamNotFound` marker instead of `upstreamUnavailable`, because claiming an outage that did not happen is the same dishonesty #695 was about. (#695)
- A benign recon 404 no longer emits a false operator alert. `binding-degradation.ts` already documented that the degradation kinds "deliberately exclude ... the benign recon 404", but only `check_realtime_threat_feed` honored it; every poll of an unknown, expired, or not-yet-registered id on the OSINT and bucket paths recorded `binding_5xx`, which feeds the 15-minute binding-degradation cron alert. A 404 is now silent on both paths. (#695)
- A `2xx` response whose body is not JSON at all (an HTML error page, a truncated response) is now classified as contract drift and stays silent, instead of escaping to the transport handler and recording a `binding_unavailable` degradation — the same false-alert class as the 404. `check_realtime_threat_feed` already guarded this; the async path did not. (#695)
- `401`/`403` from the recon service is now distinguishable from an outage. A rejected credential is an operator misconfiguration and is surfaced as such in finding metadata (`reconFailureReason`, `reconUpstreamStatus`) rather than being indistinguishable from a 5xx. (#695)

### Changed

- `UNMEASURED_MARKERS` gains a third member, `upstreamNotFound`. `stripReservedMarkers` and `test/audits/unmeasured-marker-scope.audit.test.ts` both derive their sets from that constant, so the new marker is automatically protected against upstream forgery and automatically barred from reaching a scored category. Unmeasured semantics are unchanged: all three markers still stamp `checkStatus: "error"` and withhold the verdict. (#695)
- The six async recon client functions (`callReconInvestigateStart`, `callReconInvestigationStatus`, `callReconInvestigationReport`, `callReconBucketScanStart`, `callReconBucketScanStatus`, `callReconBucketFindings`) return `ReconOutcome<T>` instead of `T | null`. Internal to the Worker — not part of the published npm surface. `callReconScan` deliberately keeps `T | null`: its four call sites only ask "did I get intel?", and it already resolved the one distinction that mattered internally. (#695)

## [3.53.0] - 2026-08-19

**No scoring-model change.** `SCORING_MODEL_VERSION` stays 1.10.0 — no weight, tier, grade band, severity penalty or profile rule moved. `@blackveil/dns-checks` goes **1.17.0 → 1.19.0** (with `PARITY_CORPUS_VERSION` in lockstep) because PR #680 changed core check source; the bump is additive and score-neutral. **1.18.0 is deliberately skipped** — that number is already claimed by a tarball vendored downstream whose source was never committed to this repository, so reusing it would leave two different artifacts sharing one version. Because `PARITY_CORPUS_VERSION` is folded into every scan cache key, this bump invalidates cached scans on deploy. That is intended: results cached before this release carry the old shapes that reported unmeasured lanes as clean passes. **One narrow score change is intentional:** a `profile: "authoritative_dns_infra"` scan whose infra probe measured nothing now returns an **ungraded** result instead of `100 (A+)`. No other profile is affected, and no scan that actually measured its checks changes.

### Fixed

- Tools that could not measure no longer report a clean pass. An unavailable lane's only finding is informational, from which the score is derived, so `osint_investigate_*`, `osint_investigation_*`, `scan_buckets_*` and `check_realtime_threat_feed` returned `passed: true, score: 100` when a capability was absent or an upstream did not answer. They now carry `checkStatus: "error"`, and the report prints `Status: not measured` with no score line rather than `✅ Passed / 100/100`. (#695, PRs #697, #698)
- Authorization refusals (`tierDenied`, `notOwned`) are returned as failed tool calls rather than green security verdicts, matching the HTTP 403 a free caller already receives from a paid-gated tool. They deliberately do **not** set `checkStatus: "error"` — that is the retryable class and would loop an agentic caller on a permanent refusal. (#695, PR #698)
- Recon poll tools distinguish "not provisioned in this deployment" from "the upstream did not answer". Previously both rendered as unprovisioned, so a live outage told operators to configure a binding that was already bound. The upstream-failure case is marked partial so it is not cached and self-heals. (#695, PR #698)
- `scan_domain` with `profile: "authoritative_dns_infra"`: when the infra probe establishes nothing, the scan no longer publishes `Overall Score: 100 (A+)` beside `No security issues found.`. The category is excluded as inconclusive and the scan returns ungraded. `official_root_hints_match` is no longer reported as a passed capability when nothing was queried — the "match" compared the check's own embedded constant against itself. (#696, PR #699)

### Added

- `dnssec` check results now populate `recordPresent`/`controlPresent`, separating unsigned (`false`/`false`), published-but-broken (`true`/`false`) and signed-and-validating (`true`/`true`). DNSSEC is the one scored category whose score band cannot answer "is this control present" — an unsigned zone lands at exactly 60 — so a uniform `score > 0` sweep reports ~95–100% adoption against a true single-digit rate. Score-neutral. (PR #680)
- Scan reports show a row for categories that were excluded as inconclusive, instead of omitting them silently, so a reader can tell "passed the web checks" from "the web checks never ran". (PR #680)
- `checkStatus` and `partial` are named in the published `CheckResult` output schema (as strings, not an enum, so a future status member stays additive rather than breaking already-deployed clients). (PR #698)

### Changed

- The ten `osint_investigate_*` / `osint_investigation_*` / `scan_buckets_*` tools no longer advertise an `outputSchema`. They are `CheckResult`-shaped only because that is the tool registry's return type; every branch including success emits an informational finding, so publishing a schema pinning `score`/`passed` as required advertised a verdict these tools never compute. Response bodies are unchanged. (#695, PR #698)
- Documented the DNSSEC adoption measurement rule (`dnssec > 60`, never `> 0`) and corrected the `missingControl` emitter list in `docs/scoring.md`, `docs/troubleshooting.md` and `CLAUDE.md`: HTTP Security sets the flag on no path, BIMI fires on a published-but-ineffective record rather than a missing one, and DMARC, DNSSEC and `authoritative_dns_infra` were missing from the list. (PR #679)

## [3.52.0] - 2026-08-15

**No scoring-model change.** `SCORING_MODEL_VERSION` stays 1.10.0 and `@blackveil/dns-checks` stays 1.17.0 — no weight, tier, grade band, severity penalty or profile rule moved. **Scores can move on non-apex hosts** because scan profile selection changed (see below).

### Fixed

- `scan_domain`: non-apex hosts with no MX that inherit their zone (e.g. `www.example.com`) are now scored with the `web_only` profile instead of being penalized for absent SPF/DMARC/DKIM/MTA-STS the apex already governs. Mail-control "missing" findings on such hosts are downgraded to informational/not-applicable; TLS, HTTP security, DNS and subdomain-takeover checks are unaffected. (#688, PR #690)
- `batch_scan`: an unexpected zero-evidence scan result (zero checks completed without an explicit NXDOMAIN/broken-DNS resolution) is now marked retryable with `error: "scan_produced_no_evidence"`, `evidenceInsufficient: true` and `scoringProfile: null`, instead of being silently graded. Explicit NXDOMAIN abstains are preserved; error placeholders no longer fabricate `mail_enabled`. (#686, PR #689)
- `batch_scan`: `format: "compact"` now returns a genuinely compact structured payload — top-level `scoringModelVersion`/`scoringConfigHash` plus per-domain `domain`, `score`, `grade`, `measured`, `findingCounts`, `categoryScores`, `scoringProfile`, `evidence`, and optional `error` — dropping per-finding and per-check diagnostics (>90% JSON reduction on a 10-domain batch). `format: "full"` is unchanged. (#687, PR #691)

### Changed

- `get_ca_policies` tool description no longer implies responses are always sample data; it now describes the per-response `representative` marker. (#417, PR #692)

## [3.51.2] - 2026-08-15

**Internal maintainability and characterization release. No public API, tool contract, scoring, schema, configuration-value, or user-facing behavior changes.**

### Changed

- Added characterization contracts for MCP transports, scan result shapes, tool dispatch parity, brand discovery fixtures, and Worker runtime configuration.
- Extracted private Worker runtime and MCP response helpers to reduce composition-root complexity while preserving route order and response envelopes.
- Centralized repeated DNS endpoint, brand-audit category, OAuth test cleanup, and operational-script endpoint constants.
- Added test-environment and coverage-strategy guidance, including the current Workerd coverage constraints.
- Removed two stale broken maintenance scripts and the redundant `@types/marked` development dependency.

## [3.51.1] - 2026-08-15

**Internal refactor only. No public API, tool contract, scoring, or user-facing behavior changes.**

### Changed

- Consolidated duplicate asynchronous brand-discovery start error construction into a shared typed helper. Existing categories, severity, summaries, metadata flags, and response shapes are preserved.

## [3.51.0] - 2026-08-14

**No scoring-model change.** `SCORING_MODEL_VERSION` stays 1.10.0 and `@blackveil/dns-checks` stays 1.17.0 — no weight, tier, grade band, severity penalty or profile rule moved. **Scores can still move**, in two specific and deliberate ways described below, because what changed is _what the scanner is willing to claim it measured_.

### Fixed — checks that could not finish inside the budget their caller allows them

A check whose external calls are sequential with fixed timeouts can be structurally incapable of returning before `scan_domain`'s 8s `PER_CHECK_TIMEOUT_MS`. `safeCheck` then discards the whole result — including findings the check had already produced — and the category is excluded and renormalized. 3.50.0 fixed `check_ssl`; this release finishes the sweep.

- **`check_http_security`'s own budget guard was dead code under a scan.** `TOTAL_BUDGET_MS = 10s` is _larger_ than the 8s per-check kill, so `safeCheck` always won the race. It remains live for direct callers, who are bounded only by the 28s `TOOL_CALL_TIMEOUT_MS` — the constant was right for one caller and wrong for the other. Lowering it would have swapped one lost category for another; each individual fetch is now bounded instead, so the check finishes and reports the headers it did read (`dualFetchHeaders` is `allSettled` and the redirect loop breaks on a throw). Where a check has its own total-budget race, that race is now armed strictly _behind_ the per-fetch budget — level with it, the race wins and discards the partial result the budget just salvaged. (#674, #676)

- **Two independent timeout clamps could void every fetch budget silently.** `parsePerCheckTimeout` permits up to 15s while `parseScanTimeout` permits as little as 5s, and nothing reconciled them — so a self-host could configure a single check to outlive the entire scan. `safeCheck`'s killer then becomes dead code, `fetchBudgetFor()` is sized against a timer that _cannot fire_, and the transient-zero retry pass is skipped. Reconciled once, at the sole consumer on the scan path. Defaults and every non-contradictory pair are untouched. (#674, #676)

- **`check_mta_sts` and `check_subdomain_takeover` are now budgeted**, completing the set of raw-HTTP scan checks. (#674, #677)

### Fixed — two budgets that would have reported an absence nobody measured

Adding a budget to a check that swallows its own transport failures converts _"slow"_ into _"absent"_. Both remaining checks had that shape, by different mechanisms, and both were repaired before the budget was wired.

- **`check_subdomain_takeover` would have issued a clean bill of health from a probe that never completed.** `probeHttpFingerprint` swallows every transport failure by design, so a budget-cut probe collapsed into the package's clean verdict "No dangling CNAME records found" — `info`, category 100, `passed` — on the largest protective weight in the model. It now withholds that claim: a sweep that found nothing is **excluded** (`checkStatus: 'error'`, `inconclusive` + `errorKind`, never `missingControl`), while evidence that survived keeps its result and score plus a non-scoring `info` note — a dangling CNAME is DNS-derived and untouched by a cut HTTP probe.

  ⚠️ **This is score-visible.** A domain whose fingerprint probe is cut previously scored 100 for `subdomain_takeover` and is now excluded and renormalized, which can move its overall score in **either** direction. This is the correct behaviour — the alternative is asserting a clean result that was never measured — but it is not invisible, and it affects only scans where the probe genuinely ran out of time. (#674, #677)

- **`check_mta_sts` would have charged −15 for a policy fetch it never issued.** Its `excludeForPolicyThrow` guard recognised only `AbortError`/`TimeoutError`/`TypeError`, and the budget wrapper rejects with a plain `Error` once the deadline has passed — so the package's confident `medium` "MTA-STS policy fetch failed" would have stood and scored. The guard now reads the budget's own state rather than the error, keeping the sentinel message out of the contract.

  `mta_sts` deliberately does **not** return a scored category after a cut: there, the cut leg _is_ the measurement. It returns `'error'` — the retryable class, unlike `'timeout'` — so the scan's transient-zero retry re-runs it unbudgeted and recovers the category. (#674, #677)

### Fixed — `check_subdomailing` serialized up to ~34 DNS round-trips

Its cost is the _count_ of sequential lookups, not any one slow call, so a fetch budget cannot help. The real driver is the tail: a single hung lookup costs `DNS_TIMEOUT_MS × 2` plus backoff (~6.5s) and blocks every sibling behind it, exceeding the per-check budget however fast the rest were.

The include-tree walk now resolves its frontier in parallel and then **replays the original depth-first walk in memory**, so `MAX_INCLUDE_PROBES` binds on exactly the same domains. That replay is load-bearing rather than incidental: the cap is applied mid-iteration in DFS order, so a breadth-first parallelization collects a _different_ 15 domains and re-scores — measured at **90 → 60** on the cap-binding parity case. Findings, severities, detail strings and scores are identical, pinned by a parity suite that is itself validated against the pre-change build. Peak in-flight lookups stay at 5, exactly what the previous batched implementation already used, so nothing is taken from the scan-wide DNS concurrency budget shared with `dmarc` and `spf`. (#674, #677)

### Fixed — the per-call DNS timeout the Worker silently discarded

`makeQueryDNS` returned a two-parameter function where `DNSQueryFunction` declares three, so the `{ timeout }` every package check passes was dropped at ~15 call sites. Honouring it would have been a regression, not a fix: with one retry configured, a caller's 5000ms becomes ~10.1s for a single logical query, against an 8s per-check budget — an inert parameter turned category-losing. The Worker now treats it as an **upper bound** callers may lower but never raise, and documents why it refuses. No caller passes below the 3000ms global, so behaviour is unchanged today. (#674, #677)

## [3.50.0] - 2026-08-14

**No scoring-model change.** `SCORING_MODEL_VERSION` stays 1.10.0 and `@blackveil/dns-checks` stays 1.17.0 — no weight, tier, grade band, severity penalty or profile rule moved. Scores can still change for affected domains, because what changed is whether a category gets **measured** at all.

### Fixed — `check_ssl` could not finish inside the budget `scan_domain` allows it

- **Every external call the check makes is now bounded by one shared deadline.** Three strictly sequential fetches with fixed timeouts — robots.txt 3s, `https://` 4s, `http://` 4s — sum to **11s inside an 8s `PER_CHECK_TIMEOUT_MS`**. On any host where the early legs ran slow, `safeCheck` killed the check and the **entire `ssl` category was lost**: 12 of 21 cold scans in the investigation, 3–4 points of movement, and different grades on a re-scan of the same healthy domain purely from cache state.

  Losing the category was the expensive part — the HTTPS/HSTS posture had usually been measured successfully by then and was discarded along with the one outstanding leg. `createFetchBudget()` composes each fetch with what remains of the budget, so the last leg gets whatever the earlier ones did not spend and the check degrades by **dropping its final probe instead of losing everything**. The dropped leg emits no finding (`checkHttpRedirect` swallows a failed probe by design), so the effect is an absent `medium`, never a fabricated one.

  Composed, never substituted: the per-fetch timeout still applies and whichever fires first wins, so the budget can only make a fetch _shorter_. No budget → the wrapper returns the same function reference, so every direct `check_ssl` call and every BSL self-host path is byte-for-byte unchanged. (#641, #673)

- **The fetch budget alone would have fixed nothing on the deployment that runs this code.** `checkSsl` also calls bv-tls-probe through a **service binding**, which bypasses the wrapped fetch entirely, carried its own fixed 8s timeout, and was invoked without a signal — so the per-check abort could not cancel it either. Worst case 7.25s of budgeted fetches **plus** 8s of probe, inside an 8s kill, on every paid and owner scan where `BV_TLS_PROBE` is bound. The probe now runs **concurrently** with the HTTPS legs (it reads only the domain, never the fetch result) on the same deadline, so the check's worst case is the MAX of the two rather than their SUM. `mergeTlsFinding` is unchanged — a probe that answers in time scores exactly as before. (#673)

  **Score impact:** domains that intermittently lost `ssl` now include it again. The category was previously _excluded and renormalized_ rather than zeroed, so a returning `ssl` can move a score in either direction — up where the SSL posture is better than the domain's average, down where it is worse. Grades stop depending on cache state, which was the actual defect.

### Fixed — `brand_discovery` reported an unmeasured sweep as an absent control

- **`missingControl: true` asserts a measurement; two `brand_discovery` paths stamped it where nothing had been measured.** One also carried `errorKind: 'dns_error'` and a title reading "could not complete" — the same contradiction #662 removed from `check_http_security`'s budget timeout and #646 from the WAF-intercepted checks. Both now emit `inconclusive: true` + `errorKind` and return the excluded shape (`checkStatus: 'error'`, `partial: true`), so the category is excluded rather than zeroed and a transient outage self-heals out of the 5-minute cache.

  The zero-candidate path was the more consequential half: it collapsed two **opposite** outcomes — discovery ran and found nothing (a clean brand estate, the _good_ result) and every discovery signal failed (nothing observed either way) — into one flag, so a clean estate scored identically to one that was never looked at. `brand_discovery` is not in `scan_domain`'s roster, so no `scan_domain` score moves; what changes is the standalone brand tools' own result, which is where the wrong claim was customer-visible. A source-scanning audit now fails any metadata literal setting `missingControl` alongside `inconclusive`/`errorKind`. (#670, #672)

### Documentation

- Scoring, grade-scale and evidence-surface docs brought up to 3.49.0, including the `/badge` coverage annotation and the `displayGradeFor` chokepoint. (#671)

## [3.49.0] - 2026-08-14

**`SCORING_MODEL_VERSION` 1.9.0 → 1.10.0. `@blackveil/dns-checks` 1.16.0 → 1.17.0** (`PARITY_CORPUS_VERSION` in lockstep).

⚠️ **Scores move DOWN for a specific, narrow shape — and the affected share of the population is UNMEASURED.** No weight, tier, grade band, `SEVERITY_PENALTIES` entry, corroboration rule, missing-control rule or profile-detection rule changed. What changed is a _count_: which delegations are counted toward the SPF trust surface. Scores are not mutated retroactively — they move on the next scan, and `PARITY_CORPUS_VERSION` keys the scan cache, so cached pre-change scores are not served.

### Fixed — the two copies of the SPF trust-surface analyzer disagreed on the one number that is scored

- **The core analyzer now counts uncataloged shared senders, matching the worker copy.** The analyzer exists twice — core `packages/dns-checks/src/checks/spf-trust-surface.ts` and worker `src/tools/spf-trust-surface.ts`. Since #566 the **worker** counted two kinds of delegation: cataloged multi-tenant platforms, and a generic heuristic for any `include:`/`redirect=` target carrying an `spf` / `_spf` / `spfNN` label — an uncataloged but plainly shared sending endpoint. The **core** counted only cataloged platforms and emitted its aggregate at `matchedPlatforms.length > 1`.

  `platformCount` and that `> 1` threshold decide whether the single **scored** trust-surface finding is emitted at all, so the split was not cosmetic: a domain delegating to one cataloged ESP plus one uncataloged one was a **2-platform** trust surface in the worker's prose and a **1-platform, un-aggregated** one to every direct consumer of the published package. bv-web-prod calls `checkSPF`, never the worker wrapper, so it under-counted — the same failure shape as part 1 (Mailjet, catalog-side, 3.42.0).

  The core adopts the worker's heuristic verbatim: same regex, same branch order (**catalog first**, so a cataloged `spf`-labelled host is still named and never degrades to the anonymous sentinel), same title, prose and metadata, and the same aggregate wording marking uncataloged members `<host> (unrecognized)`. The two copies are now behaviourally identical. (#572)

  **Scoring impact — downward only, by exactly one severity step.** Per-member findings have been `info` (penalty 0) since 1.8.0/#637, so an unrecognized sender can only move a score by pushing the count across the aggregate's `> 1` threshold:
  - **Newly charged**: domains with exactly ONE cataloged platform plus ≥1 uncataloged `spf`-labelled include, or ZERO cataloged plus ≥2 uncataloged. These emitted no aggregate before and emit one now.
  - **Magnitude, when weak DMARC corroborates**: the aggregate is `high` (−25), so the `spf` category moves 100 → 75 ≈ **−3 points of overall score** on a representative healthy 19-category `mail_enabled` roster (measured 97 → 94).
  - **Uncorroborated**: the aggregate is `info` — the finding list grows and no score moves.
  - **Already at 2+ cataloged platforms**: a larger `platformCount` and longer prose, never a new penalty.
  - **No shared senders at all**: untouched.
  - **First-party hosts** (`mail.mycompany.example`) do NOT match the heuristic and are never counted — the rule keys on an `spf` label, not on "any external include".

  Corroboration is broad (anything short of `p=reject; pct=100` with strict alignment on both `aspf`/`adkim`), so the affected population is governed by the include shape, not the DMARC posture. **It has not been measured against the 1,000-domain corpus**, and this note says so rather than implying zero.

  The parity audit gains **LEG 3**, comparing the scored `platformCount` across both copies for heuristic-matched hosts. Legs 1–2 sweep catalog keys and were blind to this by construction — an uncataloged host has no catalog entry to compare — so the heuristic could have drifted between the copies indefinitely.

## [3.48.0] - 2026-08-14

**`SCORING_MODEL_VERSION` unchanged (1.9.0). `@blackveil/dns-checks` unchanged (1.16.0).** No weight, tier, grade band, severity penalty or profile rule moved — **no score changes**. What changes is what we _say_ about a score, and which grade scale a badge prints.

### Fixed — claims we had not measured

- **A WAF-intercepted MTA-STS policy fetch no longer reassures the customer that real senders are unaffected.** When the policy fetch is challenged, blocked, or stalls past the timeout, the result correctly reports "we could not measure this" — `checkStatus: 'error'`, `inconclusive: true`, category excluded from scoring — and then the detail text quietly picked the optimistic branch: _"Real sending MTAs are not subject to the same interactive challenge, so the policy may well be reachable for mail delivery."_

  That reassurance was unearned. A sending MTA is an automated, non-browser client — structurally the same class as this scanner — and can no more solve an interactive challenge, run JS, or hold a cookie jar than we can. One intercepted fetch cannot separate _"the rule targets this scanner's User-Agent"_ (real senders fine, finding is a scan artefact) from _"the rule challenges automated clients on that host as a class"_ (the policy file real senders must fetch is unreachable to them, MTA-STS is genuinely unenforceable, and we just told a customer not to worry about a live deliverability problem). The second case is not exotic: a blanket bot-challenge rule over a whole zone is a common default, and `mta-sts.<domain>` is exactly the subdomain nobody carves out — its only consumer is automated.

  Both detail strings now state the fetch failed and why (kind-aware: block, challenge, or stall), that we cannot tell from outside whether real senders are affected, and name the one signal that distinguishes the cases. Neither branch is asserted. The same correction is applied to the comments in the shared detector `src/lib/waf-detection.ts`, whose module JSDoc had used this exact claim as its worked example. Severity stays `info`, metadata is unchanged, scores are byte-identical. (#664)

- **A `check_http_security` total-budget timeout no longer asserts the control is absent.** The 10s budget-exceeded finding carried `missingControl: true` — "measured, and the control is not there" — when what actually happened is that we ran out of time. It now carries `inconclusive: true` with `errorKind: 'timeout'`, matching the `lib/dns-error-result.ts` convention, so the category is excluded from scoring as unmeasured rather than zeroed. Latent in practice (the `isUnanalyzable` guard already short-circuits on `checkStatus === 'timeout'`), but the metadata was the residual contradiction behind the evidence-gate work. (#638)

### Fixed — the badge disagreed with every other customer surface

- **`/badge/:domain` now prints the customer-facing NIST 6-band grade and marks partial evidence.** The badge rendered the internal canonical 9-band letter while `scan_domain`, `batch_scan`, `compare_domains` and bv-web-prod all show the NIST 6-band one, so the same domain could advertise **C** on its README badge and **D** in its report at the same score — the identical defect class as #640 (grade D printed beside "Stage 4 — Hardened"). The badge now recomputes through the same `displayGradeFor` chokepoint, moved to `src/lib/ungraded-display.ts` so both surfaces read one function.

  When a scan could not complete every check, the badge additionally reads `<grade> partial` with a hover/aria title naming the coverage (`DNS Security: B — 17 of 19 checks measured`). The scan report has printed that ratio since 3.37.0; the badge was the one published surface that showed a grade with no indication it rested on partial evidence. Ungated by the 0.6 sufficiency threshold — any shortfall is disclosed, not only an insufficient one.

  Two layers guard it, because a unit test alone cannot catch a route-wiring revert: `test/badge-grade-parity.spec.ts` pins the divergent scores where the two scales disagree, and `test/audits/display-grade-ssot.audit.test.ts` source-scans the route to fail if the badge is ever re-wired to `result.score.grade`. (#638, #640)

### Added — operator documentation

- **Operator runbook §10: WAF interception of our own scanner.** How to recognise an interception from the result shape, why the exclusion is the whole remedy, and the allowlist path for our own Cloudflare WAF so first-party scans stop being challenged. Explicitly flags that our own MTA-STS wording prejudged this until #664, and that the old reassurance must not be quoted to a customer. (#638)

### Testing

- **The M365 proxy seam now pins live pass-through, not just the sample path.** Contract cases assert that a `representative: false` body passes through verbatim with the marker preserved, and — the case that actually bites — that the proxy never _synthesizes_ a `representative` field when the producer omits it. Mutation-verified in both directions. This is the guard that has to be in place before live Graph reads land on the remaining three tools. (#417)

## [3.47.0] - 2026-08-12

**`SCORING_MODEL_VERSION` 1.8.0 → 1.9.0. `@blackveil/dns-checks` 1.15.0 → 1.16.0** (`PARITY_CORPUS_VERSION` in lockstep).

### Fixed — partial-roster hardening semantics

- **Omitted hardening categories are no longer scored as failed controls.** A consumer that intentionally submits a partial roster now has every absent category excluded uniformly, matching the established core/protective absent-result semantics. Submitted and measured hardening failures remain in the denominator as failures; timeout/error hardening results remain inconclusive. This corrects a consumer-visible score interpretation and may raise scores on the next scan for partial-roster consumers. It does not mutate any stored score retroactively. The package-level hardening-roster symmetry contract locks absence versus a measured failure.

## [3.46.0] - 2026-08-12

**`@blackveil/dns-checks` 1.14.0 → 1.15.0** (`PARITY_CORPUS_VERSION` in lockstep). **`SCORING_MODEL_VERSION` unchanged — no score, `passed` flag, or grade moves.** Already re-vendored and deployed to bv-web-prod (#1964, #1975).

### Added

- **`CheckResult.recordPresent` — "was this control's record published at all".** Purely observational and deliberately orthogonal to `controlPresent`, which answers a different question: _is the control ACTIVE/ENFORCING_. A published `v=DMARC1; p=none` record and a domain with no DMARC record at all both read `controlPresent: false`, which is correct for its only consumer (`detectDomainContext` profile detection, which cares solely whether a control is doing work) and wrong for anything rendering per-check UI.

  Nor could absence be recovered from the score, because the payload genuinely did not contain it: an **absent** TLS-RPT (score 95, one `low` finding) and a **published but duplicated** one (score 95, one `low` finding) were identical on every field a consumer could read. The downstream web scanner (bv-web-prod #1964) tried both inferences — `controlPresent === false`, then "pass-band score + a non-info finding" — and would have rendered a live `p=none` DMARC as _"Optional — not set"_, stripping its severity badge and dropping it from the needs-attention count. That is strictly worse than the green-`PASS`-on-an-unconfigured-control bug it was fixing.

  Set by the eight checks that can answer the question: `tlsrpt`, `svcb_https`, `dane`, `dane_https`, `caa`, `mta_sts`, `bimi`, `dmarc`. Left `undefined` — never `false` — when the check's own DNS query failed, so an unmeasured state is never reported as an observed absence (the same rule that stops a timed-out check being scored 0). `mx` and `ssl` are deliberately NOT instrumented: a no-MX domain publishing `v=spf1 -all` scores 100 with an `info` finding calling it the NIST SP 800-177r1 §4.4.2 recommended posture, and must never be demoted to "not configured".

  **Score-neutral by construction** — `buildCheckResult` stores the flag and nothing in the scoring path reads it. `src/__tests__/checks/record-present-signal.test.ts` pins both halves: the discriminations that were previously impossible, and score literals captured from 1.14.0 for every instrumented check. (#652)

## [3.45.0] - 2026-08-08

**`SCORING_MODEL_VERSION` 1.7.0 → 1.8.0. `@blackveil/dns-checks` 1.13.0 → 1.14.0** (`PARITY_CORPUS_VERSION` in lockstep). Already re-vendored and deployed to bv-web-prod, so the web scanner and the MCP grade from the same model.

**Grades move UP, and not retroactively** — stored scores change only on re-scan. Every change below is a _double-count removal_ or an evidence gate, not a recalibration: **no weight, tier, grade band, `SEVERITY_PENALTIES` entry, or profile-detection rule changed.**

### Fixed — scoring double-counts

- **The SPF trust surface was scored twice, and it erased the category's signal.** `analyzeTrustSurface` emitted an aggregate "N shared platforms" finding (`high`, −25 under corroboration) **and also** charged `medium` (−15) **per platform** for the same condition, so the penalty scaled with how many `include:`s a record had rather than with how many distinct problems the domain has. Six cataloged platforms cost −115 and clamped the `spf` category to **0 — the identical score a domain publishing no SPF record at all receives.** SPF is one of only four categories the 1,000-domain corpus found to discriminate, so the category was returning no signal for exactly the complex senders it exists to assess. Per-platform findings are now always `info` (penalty 0, but still emitted with full prose and `dmarcCorroborated`/`dmarcPolicy`/`dmarcAlignmentMode` metadata); the aggregate remains the single scored signal. Measured, **upward only**: `spf` +0 / +15 / +30 / +60 / +75 at 0 / 1 / 2 / 4 / 6 corroborated platforms. `github.com` `spf` 0 → 35, overall 67 → 70 (NIST display **D → C**). A domain publishing no SPF still scores 0. No domain can move down — the change only lowers severities, and the two `spf` category interactions are gated on `maxScore: 0`, so a higher `spf` can only stop them firing. Applied identically to both copies of the analyzer (core + worker), parity audited. (#637)

- **`check_txt_hygiene` charged per record instead of per problem.** The jurisdiction and stale-integration loops emitted one scored finding **per record**, so a domain publishing six verification records for one service paid six penalties for a single governance condition — and record multiplicity was _already_ charged separately by the `low` "Duplicate verification records detected" finding, so it was billed twice. Both loops now group by service and emit one finding carrying `recordCount` + `records`. Bounded at **+1 point overall**: `txt_hygiene` is a hardening category and that tier is binary (1.0 pt iff `score >= 50 && passed`). Anti-flattening preserved — four _distinct_ problems still produce four penalties; only repeats of the _same_ problem collapse, and the suppression is surfaced as a visible `info` notice rather than happening silently. Gov-domain `high` vs `medium`, jurisdiction labels and native `.ru`/`.cn` skips all survive. (#642)

### Fixed — an evidence gate that was never running, and was ungated underneath

- **The non-mail email-auth downgrade had two compounding defects.** Its predicate `hasNoMx` matched a finding title **no production code path emits**, so `adjustForNonMailDomain` — the documented "parent DMARC covers it → downgrade to `info`" rule — had **never once run** against real DNS. Underneath it, the downgrade was **ungated**: `severity: 'info'` was assigned _outside_ the `apexDmarcCovers` conditional, so that boolean only selected which sentence got appended. Repairing the predicate alone would therefore have shipped a blanket amnesty — measured at **+7 to +23 points across ~28.6% of domains, crossing two to three NIST bands**.

  That would have been unsound. **Absent MX means a domain cannot RECEIVE mail; it says nothing about whether it can be SPOOFED AS A SENDER**, which is precisely what SPF/DKIM/DMARC defend. Ungated, a domain that `check_mx` _concurrently_ reports as spoofable would display A+. The downgrade now fires only where the parent's DMARC `sp=`/`p=` is `quarantine` or `reject` — real inherited enforcement, and what the documentation had described all along. Apex domains have no parent to inherit from and correctly never qualify. Net effect against the production baseline (where the rule never ran): **apex domains unchanged**; subdomains change only where enforcing parent coverage demonstrably exists. (#643)

- **`check_dane`'s not-applicable reporting is now pinned**, including the score-**100** shape actually reported: every pre-existing case covered only the score-0 pattern, so a regression narrowing the rule to "only when the score is 0" would have passed them all and still shipped the bug. (#639, #650)

### Performance

- **`scan_domain` fetched `/robots.txt` once per check that wanted it.** A single per-scan memo (`src/lib/robots-memo.ts`) now shares one fetch, keyed on the resolved URL and scoped to the `scanDomain()` call — the dominant cause of `ssl`/`http_security` timeouts on cold scans. (#648)

### Internal

- **No spec in this repo was typechecked by any gate** — both tsconfigs excluded the test trees and Vitest's esbuild transform strips types without checking them. Adds `typecheck-tests` as a **per-file ratchet** (`test/typecheck-baseline.json`), so a new error cannot be absorbed by fixing an unrelated one, and a decrease is reported for banking. Deliberately a ratchet, not a burndown. (#645, #648)
- `@cloudflare/vitest-pool-workers` 0.19.0 → 0.20.1. (#624)

## [3.44.0] - 2026-08-07

**Scoring model unchanged at 1.7.0. `@blackveil/dns-checks` 1.12.0 → 1.13.0** (package check behaviour changed, so `PARITY_CORPUS_VERSION` moves in lockstep and the bv-web-prod tarball needs re-vendoring).

**No weight, tier, grade band, severity penalty, `missingControl` rule, or profile changed** — verified by the absence of any `createFinding(` edit under `packages/dns-checks/src/checks/`. The only weights introduced (`CONTROL_WEIGHTS`) are local to `assess_spoofability`, which is `group: 'intelligence'`, `scanIncluded: false` and carries no `tier`, so it cannot move a domain's scan grade.

### Fixed — scan consistency (round 2)

Four more defects of the same family: a control asserting a value where it should abstain. Every change was measured through `computeScanScore` on the real category roster **before** being applied; anything that moved a cleanly-resolving domain's score was left unapplied and reported instead.

- **WAF-blocked and other unreachable-origin checks claimed the control was missing.** `buildWafFinding()` stamped every finding with **both** `inconclusive: true` and `missingControl: true` — contradictory, since the first excludes a category from scoring and the second zeroes it. A 403 challenge is unambiguously the first; asserting the second is absence inferred from a probe that never reached the origin. Fixed at the shared builder plus the 401 / residual-4xx / connection-failed / connection-timeout branches. **Measured: zero score movement on all seven branches** — these findings are `info`/`medium`, so they never satisfied `scoreIndicatesMissingControl`'s `critical|high` + `deterministic|verified` gate. Note the flag was load-bearing at three sites: it was the only thing forcing `score: 0 / passed: false`, so a plain deletion would have reported unmeasured checks as clean passes (`score=100 passed=true`). Replaced with an explicit `unmeasuredZero`. The 5xx and robots.txt branches never carried `missingControl` and are deliberately untouched, now pinned by regression tests. (#638)

- **`check_dane` awarded 100 for "not assessed", three ways.** (a) `dane` was absent from `MAIL_ONLY_CATEGORIES_FOR_NON_MAIL_PROFILE`, so on a non-mail domain `dkim`/`mta_sts`/`bimi`/`mx` nulled correctly and DANE alone reported a perfect score. (b) A **SERVFAIL/REFUSED silently became "not applicable"**: DoH returns HTTP 200 for SERVFAIL and the `DNSQueryFunction` `string[]` projection erases the rcode, so NODATA and SERVFAIL arrived byte-identical and an empty MX answer was read as "no inbound mail". Now corroborated via an optional `Status` rcode channel before any not-applicable claim; NXDOMAIN deliberately stays not-applicable. (c) A DANE DNS failure returned `score 95, checkStatus: 'completed'` instead of routing through `buildDnsErrorResult()` as the documented convention requires, so it could never be excluded as inconclusive. **No cleanly-resolving domain moves** (pinned at `overall === 93`); only the failure paths change, where the engine correctly excludes rather than zeroes. (#639)

- **A report could show NIST grade D beside maturity stage 4 "Hardened".** Not a calculation bug: the displayed grade uses the NIST 6-band scale (67 → D) while the maturity cap consulted the internal canonical 9-band (67 → C), so no cap fired. The cap now reads `nistScoreToGrade` — the same function that prints the letter — so the two can never disagree on screen. The internal 9-band scale is untouched for the consumers that depend on it (`compare_baseline` ordering, `/badge`, `analyze_drift`, `map_compliance`, cohort percentiles, golden tests). Additionally, a capped label now resolves from the profile's own ladder, so a `web_only`/`non_mail` domain reads "Defensive/Transport-Hardened (score-capped)" instead of being told it is "Enforcing" — a DMARC claim about a domain that accepts no mail. Scores are unchanged; only `maturityStage`/`maturityLabel` move, always downward. (#640)

- **`check_ptr` serialised its DNS lookups**, issuing `1 + |mxHosts| + 2×|IPs|` sequential round-trips — 27 for a 2-MX/12-IP domain, roughly 8.1s cold against an 8s per-check budget, which is why `ptr` timed out on cold-cache scans and recovered on warm ones. Now bounded-parallel (`PTR_LOOKUP_CONCURRENCY = 4`), reducing 27 serial round-trips to 8 rounds. **The identical 27 queries are still issued** — asserted by comparing the dispatched query set — so `ptr` measures exactly what it did before. Output ordering is preserved by an index-preserving reduce, with a regression test that inverts completion order and asserts the detail string is byte-identical. (#641)

### Fixed

Six tool-output defects found by scanning live domains against production 3.43.0. Three share one root shape — **control flow keyed on human-readable prose**, which a copy edit silently breaks with no compile error and no failing test. Each fix moves the predicate onto a structural signal.

- **`assess_spoofability` reported protection levels it had not measured.** Four paths, all the same class. The SPF/DMARC ladders substring-matched finding _detail_ prose, and the `+all` finding's own remediation text contains `-all` — so `v=spf1 +all`, maximal spoofability, was classified as hard-fail and reported `spfProtection: 100`. `computeDkimProtection` bucketed to `score >= 80 ? 100 : 80`, reporting 80 for a check score of 45. All-revoked selectors emit only an _info_ finding, so `dkimProtection` read 100 for zero usable keys while `scan_domain` had the same domain in `notApplicableCategories`. Sub-scores are now `number | null` with a `controls.{spf,dmarc,dkim}` status map; ladders read stable finding _titles_; every sub-score passes through `boundedByCheckScore()`, a structural invariant making the 45-vs-80 class impossible rather than merely fixed; the composite renormalises over measured weights only.

- **`get_domain_rank` fabricated a percentile from an empty cohort.** The local fallback synthesised `percentile = round(score)` — a rank computed without consulting one peer — and the success path passed `data.percentile` through regardless of `cohortSize`, so C1's `{percentile: 50, cohortSize: 0}` shipped verbatim. `percentile` is now `number | null` with `evidenceInsufficient` always present; one helper is the sole spelling of the abstention rule, and the prose abstains too (a payload that abstains while the text still reads "better than 50% of peers" leaves the claim where the customer sees it).

- **`explain_finding` returned remediation for defects the finding did not have.** Selection keyed only on `checkType + status`, so an SPF lookup-limit finding received the `SPF_HIGH` bucket's enumerated wording — "publish exactly one SPF record and tighten over-broad ranges" — for two defects it does not describe. Adds a 28-signature detail catalog; unrecognised details are de-specified rather than guessed.

- **`check_ptr` treated an RFC 7505 null MX as a mail host.** A null MX (`0 .`) parses to `{exchange: ''}`, so `mx.length === 1` read as one real host and the check evaluated PTR for a domain that accepts no mail. Now filters empty exchanges and returns an explicit not-applicable result distinguishing null MX from no MX.

- **`resolve_spf_chain` reported a domain at exactly 10/10 lookups as healthy.** Adds an `at_limit` issue at `high`, aligning the threshold with `check-spf.ts`, which already treated `>= 9` as high.

- **Non-mail wording contradicted the scan's own findings.** BIMI was recommended to domains that declare they send no email (RFC 7505 null MX or an SPF `-all` no-send policy), and the MTA-STS summary asserted "this domain has MX records and accepts email" in the same response that reported a null MX. Both branches are now gated on `controlPresent`, a structural signal, and are **text-only** — no severity, metadata, or category score changes.

### Changed

- **`check_txt_hygiene` consolidates per-record info findings** into one per distinct service. Score-neutral (info carries a 0 penalty; asserted before and after).

### Internal

- **`isNoSendPolicy` deduplicated** into `packages/dns-checks/src/checks/spf-analysis.ts` and imported by both `check-spf` and `check-bimi`, replacing a second byte-identical copy that carried a "must stay in lockstep" comment — the same drift hazard that required a tripwire for the SPF trust-surface catalog.

- **A DNS mock in `test/assess-spoofability.spec.ts` never worked.** It read `Number(searchParams.get('type'))` against `type=TXT` → `NaN`, so every record-dependent assertion in the file passed vacuously (a `p=reject` fixture was being scored as "no DMARC record"). The two other specs matching that pattern echo `type` into the DoH question only and return unconditional answers, so they are unaffected.

## [3.43.0] - 2026-08-07

**Scoring model unchanged at 1.7.0. `@blackveil/dns-checks` 1.11.0 → 1.12.0** (package check behaviour changed, so `PARITY_CORPUS_VERSION` moves in lockstep and the bv-web-prod tarball needs re-vendoring). No weight, tier, grade band, or severity penalty changed — **scores move because detection coverage improved, not because policy did.**

### Added

- **DKIM selector coverage for 8 providers the probe could not reach** — 16 selectors, each backed by an observed key on a named domain. A total selector miss does not merely lose a finding: it hard-floors the `dkim` category at 50, and with DKIM at importance 10 in the `mail_enabled` core pool that costs roughly 6.5 overall points — enough to move a NIST band on a domain whose email authentication is actually fine. Live DoH probing on 2026-08-06 found **fastmail.com publishes nothing at any of the 24 existing selectors** while carrying real keys at `fm1`/`fm2`/`fm3` — a complete false negative for every Fastmail-hosted domain. Added: Fastmail (`fm1`–`fm3`), Mailchimp (`k2`, `k3`), HubSpot (`hs1`, `hs2`), Klaviyo (`kl`, `kl2`), Mailgun (`mg`, `pic`), SendGrid legacy (`smtpapi`, `m1`), Zendesk (`zendesk1`, `zendesk2`), Mailjet (`mailjet`). (#630)

  **Score direction — corrected 2026-08-06.** This entry originally claimed "scores move UPWARD only, and only for domains that were false negatives." **That is wrong, and it was published in the 3.43.0 release notes before being caught by a live post-deploy sweep.** Widening the selector list is _not_ monotonically score-increasing: finding more keys also finds more defects in those keys. Verified live against prod — `github.com` scores **lower** after this release, because the newly added `smtpapi` selector (absent at v3.42.0, present now) carries a legacy 1024-bit RSA key that emits a **`high`** finding which previously could not exist. The accurate statement: **domains that were total false negatives move up (fastmail.com 50 → 70), and domains whose newly-visible selectors carry weak or legacy keys move down.** Both directions are correct behaviour — the scanner is now measuring keys it previously could not see — but the release must not claim the movement is one-way.

- **Cognitive (Mandela-effect) lookalike generation** — the existing generators emitted **motor** errors only (keyboard adjacency, omission, duplication, dot insertion, TLD swap, homoglyph), all of which model a finger slip by someone who knows the correct spelling. A Mandela-effect misspelling is a _cognitive_ error — the spelling a large population believes is correct, typed deliberately — and no motor operation reaches one except by coincidence. `generateCognitiveLookalikes()` adds non-adjacent phonetic substitution, orthographically-bounded insertion (an inserted letter counts only when it completes a real English cluster — `tch` is what produces `sketchers`), and morpheme swap (`stain`→`stein`, `tunes`→`toons`), which no edit-distance mutator can propose at all. Kept as a separate function with its own cap: `generateLookalikes()` sorts alphabetically and slices at `MAX_PERMUTATIONS`, which most brands already saturate, so folding these in would have silently evicted existing motor candidates. (#629)

### Fixed

- **Two unreachable DKIM SaaS-attribution patterns**, both found while measuring the above. The HubSpot entry in `DKIM_SAAS_PATTERNS` could never match, because no selector in the list could produce the required CNAME chain — `dkim-selectors.ts` claimed "Klaviyo/HubSpot default to `dkim1`/`dkim2`", which they do not. The Mailgun pattern matched `mailgun.org`, but the measured DKIM CNAME target is `dkim.mailgun.net`; `mailgun.org` is the sending subdomain customers are told to create, never the delegation target, so that pattern never matched a real chain either. (#630)

- **`check_lookalikes` no longer reports a brand's own defensive registration as third-party.** (#629)

### Changed

- **`COMMON_DKIM_SELECTORS` is now exported from the package index**, so downstream consumers can assert provider coverage instead of keeping a second copy that would drift — and drift here is scored as a real finding. `dkim-selector-coverage.test.ts` guards each provider and carries two control arms (an unlisted selector must still read as not-found; a total miss must still floor at 50) so the suite cannot pass vacuously against a list that matched everything. (#630)

### Removed

- **Dead `src/tools/mta-sts-analysis.ts` duplicate.** Nothing in `src/` imported it — `check-mta-sts.ts` takes `checkMTASTS` from `@blackveil/dns-checks`, and the package's own `checks/mta-sts-analysis.ts` exports the same 10 functions; only a spec kept the worker copy compiling. It was also stale in a way that mattered: its TLS-RPT helpers still attached `missingControl: true` to the `mta_sts` "TLS-RPT record missing" finding, contradicting the scoring model 1.6.0 decision that absence in this category grades rather than zeroes. No score was affected (the module was unreachable), but it read as live to any grep of `src/tools/` and produced a wrong first conclusion twice during the 3.42.0 review. (#621)

### CI

- **`codeql-action/init` and `/analyze` are pinned in lockstep, with a Dependabot group to keep them that way.** Dependabot keys the `github-actions` ecosystem on the full action path, so it opened one PR per sub-action; since `init` writes a version-stamped config that `analyze` refuses to read at a different version, each such PR was red on arrival (`Loaded a configuration file for version 'X', but running version 'Y'`). The split had recurred at v4.37.0, v4.37.3 and v4.37.4. (#631)

- **`publish.yml`'s version-sync job is now a read-only verification gate.** It previously pushed an auto-bump commit to `main`, which protected-branch rules reject unconditionally — that failed the job on **every release from 3.40.0 through 3.42.0**, skipping npm publish, Cloudflare deploy, registry publish and Create GitHub Release, and forcing the GitHub Release to be cut by hand each time. The documented "pre-bump so it becomes a no-op" escape never worked: the step re-serialized `server.json` with `JSON.stringify(o, null, '\t')`, reindenting the committed 2-space file to tabs, and the no-op guard `git diff --cached --quiet` is a byte test. The job now asserts all four version surfaces already match the tag and writes nothing. (#632)

## [3.42.0] - 2026-08-04

**Scoring model 1.6.0 → 1.7.0. `@blackveil/dns-checks` 1.10.0 → 1.11.0** (package check behaviour changed, so `PARITY_CORPUS_VERSION` moves in lockstep and the bv-web-prod tarball needs re-vendoring).

### Changed

- **Mailjet is now recognised in the core SPF trust-surface catalog.** The worker layer learned Mailjet in 3.36.x (#566 / #570), but the parity-locked core catalog did not — so every DIRECT consumer of the published package under-counted the trust surface, reporting e.g. "2 shared platforms" for a three-ESP record. bv-web-prod is such a consumer: it calls the package's `checkSPF`, not the bv-mcp worker wrapper, so its scan output carried the under-count. The registrable key `mailjet.com` is now in `MULTI_TENANT_PLATFORMS`, matching `spf.mailjet.com` and any Mailjet sub-host through the existing suffix rule. (#614, closes part 1 of #572)

  **This moves scores for a narrow population, and the direction is down.** The worker's trust-surface post-processor reconstructs its DMARC context from the core's own trust-surface finding metadata, falling back to no-corroboration when the core recognised nothing. A Mailjet-only SPF record previously produced no core trust-surface finding at all, so the worker always defaulted to `info`. The core now supplies real corroboration metadata, so a Mailjet include on a domain with `p=none` and relaxed alignment surfaces as `medium` (the ordinary −15 severity penalty on the `spf` category) rather than `info`. This is the existing corroboration rule finally applying to Mailjet as it already did to the other 18 cataloged platforms — Mailjet was the anomaly, not the new severity. Domains with enforcing DMARC are unaffected. The affected population is unmeasured against the corpus.

  Deliberately NOT included: counting unrecognised broad shared senders toward the trust-surface total (part 2 of #572). That moves the `matchedPlatforms.length > 1` emission threshold and would re-grade corpus-wide, so it stays an explicit operator call; the core carries a documented `it.todo` rather than silently adopting either semantics.

- **`hono` 4.12.32 → 4.12.34** — moderate ReDoS in the CORS middleware via `Access-Control-Request-Headers` ([GHSA-8j4g-w8fx-2239](https://github.com/advisories/GHSA-8j4g-w8fx-2239)). Minimal fix version taken rather than the available 4.13.0. (#615)

### Added

- Core coverage for the SPF trust-surface catalog (`packages/dns-checks/src/__tests__/checks/spf-trust-surface.test.ts`). The core had none, which is why the worker/core catalog drift went unnoticed.

## [3.41.0] - 2026-08-03

**Scoring model 1.5.0 → 1.6.0. `@blackveil/dns-checks` 1.9.0 → 1.10.0** (package scoring behaviour changed, so `PARITY_CORPUS_VERSION` moves in lockstep and the bv-web-prod tarball needs re-vendoring).

Both changes here were driven by a **1000-domain stratified measurement** of the live model rather than by argument — a Tranco-derived corpus spanning four popularity bands, 154 TLDs, and four detected profiles, scanned locally at model 1.5.0 with zero attrition.

### Changed

- **MTA-STS absence is now graded, not category-zeroing — most domains score HIGHER.** Across the corpus, `mta_sts` had a mean score of **3.3 with 96.5% of measured domains scoring exactly zero**. A control that virtually nobody passes is a flat penalty, not a discriminator: it separated no domains while consuming 3 of ~80 base points and zeroing its own category. Independent research found no documented incidents attributable to a missing MTA-STS policy and a ~29.6% misconfiguration rate among adopters. Absence now behaves like CAA, SVCB-HTTPS and TLS-RPT, which deliberately do not set `missingControl` for exactly this reason. **The weight (3), the severity, and the tier are unchanged** — only the zeroing behaviour. Deployed-but-broken MTA-STS is untouched: a bad `version:`, a missing or `none` `mode:`, an uncovered MX set, and an unfetchable policy all continue to emit confident graded findings, and a test now locks that boundary. Measured impact on a 150-domain resample, restricted to the 141 domains where no check's status changed between runs: mean **+1.73**, median +2, **nothing moved down**, maximum gain +4, and **14 domains (9.9%) crossed a NIST band — every one upward** (C→B 9, D→C 3, B→A 1, F→D 1). (#610)
- **CAA long-TTL threshold corrected to the CA/Browser Forum floor.** It shipped in 3.40.0 at 24h, which was a guess with an arbitrary buffer. Direct measurement of all 161 CAA-publishing corpus domains found 135 RRsets with a **maximum TTL of 21600s (6h)** — and since the BR rule permits issuing within the record's TTL _or_ 8 hours, whichever is **greater**, the 8h floor dominated every observed TTL and the finding could not fire by construction. The threshold is now the 28800s floor itself, so the finding fires only when a TTL genuinely extends the reuse window beyond it. It will still fire very rarely; that is a property of real-world CAA TTLs, not a dead detector, and the code comment records the measured basis so it is not re-tuned. (#610)

## [3.40.0] - 2026-08-03

**Scoring model 1.4.0 → 1.5.0.** Three new detection families measure defects that were previously invisible. No weight, tier, grade band, severity penalty, missing-control rule, or profile-detection rule changed — but scores move, and a domain may move in **either** direction, because two DKIM parser fixes also remove false positives. Consumers comparing two scans should read `scoringModelVersion` before attributing a delta to the domain. (#607)

### Added

- **NS — lame delegation ("Sitting Ducks") detection.** A parent zone delegating to a nameserver whose hostname resolves to no address is the precondition for the Sitting Ducks hijack class: the domain keeps resolving via its healthy nameservers, so the fault is invisible in normal use, while an attacker who claims the unclaimed nameserver at its DNS provider becomes authoritative without ever touching the registrar. Partial (some nameservers still resolving) is a scored `high`; total non-resolution routes to the existing inconclusive path rather than scoring 0, since it cannot be distinguished from a resolver-side outage. Bounded at 4 probes regardless of NS count. Note the limit honestly: Workers cannot open UDP to an individual nameserver and the DoH response exposes no `AA`/`Status`, so classic lame delegation (nameserver answers, but non-authoritatively) remains unobservable — the finding text states its evidence basis. (#601)
- **CAA — enforceability signals.** A long CAA RRset TTL widens the window in which a CA may still act on a withdrawn issuance policy: the CA/Browser Forum Baseline Requirements permit issuing within the record's TTL **or** 8 hours, whichever is _greater_, so a long TTL extends rather than caps it. Flagged above 24h. Separately, a CAA policy on an unsigned zone is strippable in transit — the DNSSEC-validation mandate in force since 2026-03-15 has an explicit "Insecure" escape hatch, and only ~7% of CAA-publishing domains sign their zone. Read from the CAA lookup's own `AD` flag, so it costs **no additional subrequests**. Both `low`/`info`. (#603)
- **DKIM — record abuse surface.** `s=` admitting neither `email` nor `*` (verifiers are obliged to ignore such a key for mail), `h=` omitting sha256 entirely, sha1 listed alongside sha256, and multiple DKIM RRs published at one selector. (#602)

### Fixed

- **DKIM tag parsing dropped every tag on records with RFC-legal whitespace.** The parser required a bare `tag=`, but the RFC 6376 tag specification permits folding whitespace around the equals sign. A record written `v=DKIM1; p = MIGf…` returned `undefined` for **every** tag — and for `p=` that read as "no key material", surfacing a spurious revoked-key finding on a perfectly valid record. Affected domains will score **higher** under 1.5.0. (#602)
- **DKIM test mode missed on multi-flag records.** `t=` is an unordered colon-separated list, so `t=s:y` did not register as test mode; the old match could also fire on free text inside the `n=` tag. (#602)
- **DMARC subdomain scans now name the parent/child asymmetry.** Scanning a subdomain directly under a parent publishing `p=reject; sp=none` reported a generic "DMARC policy set to none", which is true but does not convey the shape of the risk — the parent is locked down while this child is wide open, which is exactly why an attacker picks it. The detail now states both. The finding title is deliberately unchanged: it is matched by exact string at two post-processing sites, and appending to it would have silently broken the non-mail downgrade and impersonation escalation for this very case. (#606)
- **Scoring config: `coreWeights` overrides were silently inert.** `buildGenericContext` reads `config.coreWeights` only when no domain context is supplied, and the scan path always supplies one — so a `SCORING_CONFIG` of `{"coreWeights":{…}}` parsed, validated, appeared in the effective-config hash, and changed no score. `PROFILE_WEIGHTS` is now the single weight source, a structural audit fails if a duplicate table reappears, and an inert config key warns. Weight overrides must be expressed as `profileWeights.<profile>`. (#599)
- **Reproducibility stamps now truthful at every exit.** The effective-config fingerprint is stamped on all `scanDomain` return paths including the NXDOMAIN and DNS-broken short-circuits; a cache hit replays the hash it was originally scored under; and `batchScan` threads one fingerprint per batch into error placeholders, which previously reported `default` while a scanned sibling in the same response reported the override hash. (#600)

### Changed

- **BIMI and TLS-RPT impact claims calibrated to the evidence.** The BIMI category fallback claimed a missing logo makes "impersonation harder to spot" — an unevidenced phishing-detection claim on a customer-facing surface. There are no controlled studies showing BIMI reduces phishing susceptibility, and the closest precedent is a peer-reviewed null result for Extended Validation certificates. BIMI is now described as a brand-presentation control, with the caveat that a verified logo renders on any DMARC-passing message including one sent from a compromised mailbox. TLS-RPT no longer claims to surface active downgrade attacks; it is framed as the operational feedback loop that keeps MTA-STS enforced rather than rolled back after an outage. **No scoring credit or severity changed for either.** (#606)
- **`docs/scoring.md` now states the score's scope and limits.** Records that the graded controls are brand-protection and deliverability posture, enumerates what is structurally invisible to the grade (account takeover, lateral BEC from a legitimate mailbox that passes DMARC, attacker-owned lookalikes with their own valid records, free-webmail BEC, response-based attacks), and states that no published dataset correlates these controls with incident rates in either direction. No number, letter, weight, or threshold changed. (#605)

### Removed

- **Dead `src/tools/caa-analysis.ts`.** It was imported by exactly one thing — its own test — while production went through the package copy. The test passed while exercising unreachable code and the live implementation had no coverage of its own; the cases are ported to the package. (#604)

## [3.39.0] - 2026-08-02

### Added

- **`@blackveil/dns-checks` 1.9.0 — the package now owns the non-resolving guard.** A domain that does not resolve has no security posture to measure; running the check matrix against one manufactures clean passes (no bad DNSSEC to find on a dead name, no dangling CNAME, no lax DANE — those categories scored 100 for the absence of problems only a real domain could have). bv-mcp's orchestrator already guarded this (`scan-domain.ts` → `buildNonResolvingResult`, `overall: null` on apex RCODE 3), but the guard was never in the shared package, so consumers running their own orchestration got no short-circuit. `computeScanScore` now accepts an explicit `resolution` signal (the orchestrator tri-state verbatim — `true`/`false`/`'broken'` — plus package-native spellings) and, when no signal is passed, derives a floor from the check roster itself, keyed on check-ns concluding no-NS-AND-no-A via a structured metadata marker. Conservative by design: reports `unresolvable` (never claims `nxdomain` — this evidence cannot tell absent from broken), ignores an errored ns check (inconclusive is not proof of absence), and is not vetoed by positive evidence elsewhere (a DNS-level fact outranks an HTTP-level observation from a parking origin). Abstains through the existing `overall: null` / `evidenceInsufficient` channel, so consumers already handling ungraded scans need no change. `PARITY_CORPUS_VERSION` moves to 1.9.0 in lockstep. (#597)

### Fixed

- **A measurement failure no longer selects the scoring weight table.** Profile resolution treated an errored measurement as evidence when choosing the weight profile; an inconclusive check is now excluded from profile selection the same way it is excluded from scoring. (#597)

## [3.38.0] - 2026-07-31

### Added

- **A per-consumer `BV_MOBILE_INTERNAL_KEY`, scoped to `/internal/tools/*` only.** The BizFit mobile Worker calls `/internal/tools/call` for `scan_domain`, and the only credential that door previously accepted was `BV_WEB_INTERNAL_KEY` — a bidirectional shared bearer with bv-web-prod, so a leak on the mobile side would have exposed bv-web-prod's credential in both directions and made revocation a coordinated multi-repo operation. `internalLenientAuthGate` is now a factory taking the env-var names it accepts: `/internal/tools/*` takes either key; `/internal/analytics/*` and `/internal/tenants/*` remain `BV_WEB_INTERNAL_KEY`-only, and tests pin that scoping. (#594)
- **`scan_domain`'s `structuredContent` now carries the individual findings, not just their counts.** `findingCounts` previously told a caller "3 critical" with no way to say which three — the full `Finding[]` the counts were already filtered from sat one line above, unemitted. A new `findings` array is added alongside `findingCounts`, additive and backwards-compatible: same source (`result.score.findings`), same order (as produced, never re-sorted), no length cap, field-for-field passthrough of `category`/`title`/`severity`/`detail` (the internal `metadata` bag is deliberately excluded). `detail` is already sanitized at `createFinding()` construction time and is passed through verbatim. `scan_domain` is in `NON_CHECK_RESULT_TOOLS` and so has no `outputSchema` to update for this change.

### Security

- **`createFinding()` now sanitizes `title`, closing the last unsanitized LLM-facing channel out of that chokepoint (F7 / OWASP LLM01).** `detail` and `metadata` were both routed through `sanitizeStructuredString`; `title` was returned verbatim, despite production code interpolating fully attacker-controlled DNS data into it — `checks/check-dkim.ts` builds `Unknown DKIM key type: ${keyTypeMatch[1]}` from a `k=` capture on the scanned domain's own DKIM TXT record, so whoever controls a domain submitted for scanning controls that substring. The title reaches an LLM through both the prose report and the `structuredContent.findings` array added above, so sanitizing at construction covers both channels at once rather than at one emission site where the two can silently drift apart. Ordinary titles are byte-identical after the change (asserted by test); no score, grade, or finding-identity behavior changes.

### Fixed

- **Brand discovery no longer auto-includes a candidate domain on a partial in-bailiwick nameserver match.** `correlateNs` returned `confidence: 1, matchType: 'in_bailiwick'` for any non-empty in-bailiwick subset — one matching nameserver out of five was treated as a full match, and downstream `evidenceTier('ns', …)` returned `'strong'` from `matchType` alone, so `clearsOwnershipGate()` auto-included the domain into a customer's portfolio with no corroboration. An attacker could get themselves attributed INTO a customer's portfolio — the inverse of the false-accusation defect the ownership-attribution campaign fixed. A full (100%) in-bailiwick match is now required; a partial match falls through to the existing `set_overlap` ratio math and lands at `medium`. Also deleted three never-read candidate-side fields (`soaInBailiwick`, `spfIncludesSeedApex`, `httpRedirectToSeedApex`) whose values are controlled by whoever operates the candidate zone — ownership verdicts require seed-side control, now enforced at the type level. New audit `test/audits/ns-in-bailiwick-full-match.audit.test.ts` locks both behaviors. (#581)
- **The "was this check genuinely measured?" predicate is unified — closing the out-of-union `checkStatus` scoring hole (dns-checks 1.8.0).** Four sites answered the question in two incompatible forms (one allowlist, three denylists), diverging on out-of-union status values — which are reachable at runtime because cached `CheckResult`s are re-read from KV via `JSON.parse` with no revalidation across deploy version skew. Under the denylist form, a skewed entry was treated as fully measured and could be silently awarded full credit (`categoryScores[key] ?? 100`), while the evidence-sufficiency gate — the module that exists to prevent exactly this — never fired because it asked the question differently. All four sites now call a single exported `isCheckMeasured()` on allowlist semantics: anything outside the known-safe set is distrusted. (#578)
- **The tracked-`node_modules`-symlink incident class is now unrepeatable — ignore sweep, pre-commit mode gate, and an index-scanning CI job.** All 29 directory-only `.gitignore` patterns lost their trailing slash (a `dir/` pattern matches directories only, so a symlink named `node_modules` sailed past), the pre-commit hook gained a default-deny gate on staged mode-120000 entries read from the staged index (so `git add -f` can't route around it), and a new `symlink-portability` CI job enumerates symlinks via `git ls-tree -r HEAD` — an index scan has no `find`-prune to get wrong — failing any tracked symlink with an absolute or `~`-relative target. (#585)

## [3.37.0] - 2026-07-29

### Added

- **`check_ssl` now returns the certificate issuer and expiry its own description had been promising.** The tool description advertised "the issuer (Certificate Authority), expiry date (when the certificate expires), supported protocol versions (TLS 1.2/1.3)" while the tool returned none of the three — its own success finding said certificate expiry required "a dedicated TLS scanner". A caller reading the description had no way to know the capability did not exist. `@blackveil/dns-checks` gains a `cert` module (**1.7.0 → 1.8.0**, additive) that reads issuer, `notBefore`/`notAfter`, SAN count and serial from public Certificate Transparency logs, and `check_ssl` attaches them at `metadata.certificate`. The description is corrected in both directions: it now states the CT sourcing (these fields describe the most recently **logged** certificate, which may differ from the one currently served) and states plainly that negotiated TLS protocol versions and cipher suites are **not** returned — those remain available only through the operator-only `BV_TLS_PROBE` binding.
- **Certificate metadata is strictly non-scoring.** It attaches to `CheckResult.metadata` and never appends a `Finding`, so the `ssl` category score, the check matrix, and the scoring parity corpus are untouched — a Certspotter outage or rate-limit can never move a domain's grade. (Contrast `mergeTlsFinding`, which does append a finding and therefore does affect scoring.)
- **Enrichment is opt-in per call site, defaulting OFF, to protect a shared third-party quota.** Certspotter's free tier is ~100 requests/hour/egress-IP and is shared across everything this Worker does. Only the direct `check_ssl` tool opts in — it is the tool that surfaces the field, is called one domain at a time, and is result-cached. The fan-out callers (`scan_domain`, which dispatches 17 checks per invocation, plus `validate_fix` and `simulate_attack_paths`) leave it off: none of them surfaces the field, so the request would be pure cost, and an exhausted quota would mean no metadata for any caller. Turning it on more widely wants a cache in front of Certspotter, which this Worker does not have today. The CT subrequest is abort-composed with the caller's signal, so a scan- or per-check timeout cancels it rather than leaking it from the subrequest budget (R7).
- **Key strength is deliberately absent from this Worker's output.** Banding a public key requires decoding the X.509 DER, which needs `node:crypto`; this Worker runs without `nodejs_compat`. Rather than guess, no DER parser is injected and the band stays `unknown`. `@blackveil/dns-checks` keeps its zero-`node:`-import, runtime-agnostic guarantee by taking the decoder as an injected `DerKeyParser` — a host that can decode (bv-web-prod, which has `nodejs_compat`) supplies one and gets real banding.

### Fixed

- **Worker validation can no longer report success while hiding runtime failures.** The global Vitest unhandled-error suppression is replaced by an exact filter for the Cloudflare pool's known `Worker exited unexpectedly` teardown wrapper, unread HTTP response bodies are cancelled safely without floating rejections, Node-only report tests are isolated from the Workers pool, and typed `no-floating-promises` linting now covers Worker source.
- **Request and binding boundaries now fail safely.** Internal and tenant JSON routes enforce byte limits while streaming rather than after buffering, Wrangler-generated runtime/binding types are checked in and enforced in CI/deploy, and the Worker export is validated with `satisfies ExportedHandler<Env>`.
- **Cross-request state and Durable Object integration are hardened.** RDAP bootstrap caching no longer shares active fetch promises across Worker requests, QuotaCoordinator callers use typed RPC, ProfileAccumulator initializes its SQLite schema under constructor concurrency control with an explicit schema version, and stale in-memory daily rate-limit entries are pruned.
- **Production diagnostics and configuration are current.** Workers tracing is enabled at 1% sampling, remaining operational warnings use the structured logger, and all Worker compatibility dates advance together to 2026-07-29.
- **`discover_subdomains` was effectively non-functional whenever crt.sh was unreachable.** The direct (non-`BV_CERTSTREAM`) enumeration path depended on a single public CT source: any crt.sh timeout, 5xx, or network error returned `sourceUnavailable` with zero subdomains, so for a domain with many live subdomains the tool reported nothing for hours at a time (observed against `bnz.co.nz`, 2026-07-26). The Certspotter endpoint referenced in the shared certstream layer was never reachable from this path, so there was no failover in practice. The path is now resilient in three layers: (1) **real multi-source failover** — crt.sh → Certspotter, each normalized into the same aggregation and tried in order until one answers authoritatively, with a bounded same-source retry plus backoff on a transient outcome; (2) **last-known-good fallback** — a clean enumeration is cached per domain (7-day TTL, `SCAN_CACHE` KV) and re-served on a total live-source outage marked `stale: true` with `cacheAgeMinutes` and an explicit staleness banner in the formatted output, because a flagged stale list is far more useful to a security caller than an empty result; (3) **per-source observability** — every attempt emits a `ct_source` log line carrying the source and its outcome (`ok`/`empty`/`http_error`/`timeout`/`error`) so upstream outages are visible and alertable instead of silently degrading the tool. The stale fallback is also consulted when the 24s synchronous budget trips before a direct source can run (a KV read costs milliseconds, unlike the 10s fetch there is no longer budget for), so a slow certstream fast path degrades to data rather than an error. The explicit `sourceUnavailable` error (`isError: true`) is now reached only when every live source failed _and_ no cache exists; a genuine "queried, none found" answer is still distinct from both. `force_refresh` continues to bypass the certstream fast-path cache but no longer suppresses the stale fallback — a total outage must never return a passing empty result. The last-known-good cache is never written from a `sourceUnavailable`, `partial`, or already-`stale` result, so an outage cannot poison the fallback.

Correctness release: an unmeasured domain (never scanned, or scanned but not scoreable) no longer
receives a fabricated _failing_ grade anywhere in the stack. `@blackveil/dns-checks` widens
`ScanScore.overall` / `ScanScore.grade` to nullable (**1.5.4 → 1.6.0**), and every downstream
consumer — `batch_scan`, `compare_baseline`, `compare_domains`, `analyze_drift`, the `/badge` SVG,
`map_compliance`, `generate_fix_plan`, `prioritize_portfolio_leads` — now abstains instead of coercing
`null` into `0` / `'F'` / `false` / `'stable'`.

### Fixed

- **`batch_scan` no longer fabricates a failing grade for a domain it never measured.** `emptyResult()` hardcoded `score: 0, grade: 'F', passed: false` for an invalid domain, an exhausted batch budget, or a scan that threw — publishing a fabricated failing _measurement_ about a real named organisation into customer reports. Those results now carry `score: null`, `grade: null`, `passed: null`, `maturityStage: null` and a new always-present `measured: false`, and every text surface renders `not measured`. The same fabrication in `compare_domains`' formatter (`result.grades[domain] ?? 'F'`) is removed.
- **`compare_domains` no longer fabricates per-category weaknesses for a domain it never measured — nor deletes a real one because of an unmeasured sibling.** `categoryComparison` was built over every valid result with `categoryScores[category] ?? 0`, and an unmeasured domain's category map is `{}`: it acquired a failing 0 in every category, which surfaced as ~18 named "unique weaknesses" beneath its own `not measured` line, an `✗ 0` column in the full-format table, and `{"<domain>":0}` per category in `structuredContent`. The same zeros then sat in every OTHER domain's comparison set, so `others.every(s => s >= 50)` **deleted the measured domain's genuine deficiencies** from `uniqueGaps`. The comparison is now keyed by the measured domains only (a scan whose checks ran but did not score keeps its real per-category numbers), a not-applicable category carries `null` rather than `0`, and every gap predicate and table column skips nulls.
- **`map_registrar_products` no longer sells three products for a domain nobody measured.** The producer set `assessed` and the formatter never read it, so an unmeasured domain rendered `**Score:** not measured | **3** recommended` followed by three priority-tagged upsells justified by "DMARC not observed" — recommendations derived entirely from non-observation. `prioritize_portfolio_leads` already suppressed exactly this from the same producer output; the two tools gave opposite answers about one input. The three scan-driven products now abstain at the producer (`recommended: false, priority: 'none'`) when no check ran, and the formatter prints the shared note (`No checks ran for this domain, so no product gap could be assessed.`) with no product list and no recommended-count claim. A registry-lock recommendation resting on RDAP evidence — fetched independently of the scan — is deliberately still reported.
- **`scan_domain`'s prose no longer prints `Stage 0` while its own payload abstains.** The maturity line rendered `Email Security Maturity: Stage 0 — Does not resolve` under `Overall Score: not measured`, while `structuredContent.maturityStage` was `null` and `generate_fix_plan` said `not measured` for the same domain. The stage NUMBER is now gated on the same `isGraded` condition the payload uses; the label is kept, and a graded domain genuinely at stage 0 still prints `Stage 0`.
- **Ungraded results are no longer silently coerced by downstream consumers.** `compare_baseline` returned `passed: false` for an unmeasured domain on the score rule (`null < 50` is `true` in JS) while silently _passing_ it on the grade rule (`GRADE_ORDER.indexOf(null)` is `-1`) — a CI/CD policy gate failing and passing the same unmeasured domain at once. It now returns `passed: null` (INCONCLUSIVE) plus `inconclusiveRules`, never a pass and never a fail. `analyze_drift` returned `'stable'` on a `NaN` delta and now returns `'inconclusive'`. `compare_domains` excludes ungraded domains from the winner race instead of sorting them as `0`. The `/badge` SVG renders an explicit `unknown` badge. `map_compliance`, `map_registrar_products`, `prioritize_portfolio_leads` and `generate_fix_plan` render `not measured` instead of `null/100 (null)`. `prioritize_portfolio_leads`' portfolio rollup excludes ungraded leads instead of averaging them in at zero.
- **A scan that measured almost nothing is no longer presented as a scan of a domain that has almost nothing.** When most checks failed to run, the engine still emitted a confident letter grade, and every failed check was silently reclassified as _not applicable_ — so a resolver outage or a per-check timeout read, in a customer report, as an absent control. Two conflations are removed. (1) `computeScanScore` now withholds the grade entirely (`overall: null`, `grade: null`, `evidenceInsufficient: true`, plus a plain-English `evidenceNote`) when a scan completes fewer than `thresholds.evidenceSufficiency` (default **60%**) of its attempted checks; findings and `categoryScores` are still returned. (2) `detectDomainContext`'s `failureRatio` counted an _unmeasured_ check as a _failed_ one, so a transient failure pushed the domain into the lenient `minimal` weight table — the measurement failure selected the lens that then graded it. It now counts only measured checks, in both numerator and denominator, so a scan in which every check completed produces an identical ratio, profile and score.
- **`inconclusive` and `notApplicable` are now strictly separate states — superseding the `[3.24.0]`-era "guaranteed subset" note.** `isCategoryNonApplicable`'s Rule 1 filed a timed-out or errored check under `notApplicableCategories` — literally "we measured, and it does not apply" — for a check that never ran. The `[3.24.0]` entry below documented `inconclusiveCategories` as a guaranteed **subset** of `notApplicableCategories`; that guarantee no longer holds. As of this release the two arrays are disjoint: a category is inconclusive (could not be measured) XOR not-applicable (measured, genuinely doesn't apply), never dual-listed. A consumer that read `notApplicableCategories` as the union of "not scored" must now read `notApplicableCategories.concat(inconclusiveCategories)`.
- **`map_compliance` no longer reports a compliance FAIL for a control nobody could measure.** A control whose mapped categories produced no data at all, or whose matched checks never completed (`checkStatus: 'timeout' | 'error'`), now reports `not_assessed` — never `fail` — and is excluded from its framework's per-control denominator (`assessedControls`, not `totalControls`), so one slow resolver no longer drags a healthy domain's percentage down. A control with a mix of completed and transient categories grades on the completed ones only. A total transient outage (every attempted check failed to complete) now reports `assessed: false` with a caveat that says "checks attempted, none completed" — distinct from the genuine-no-evidence caveat for a domain nobody could resolve at all.
- **Cross-tool alignment: `generate_fix_plan`, `map_registrar_products` and `compare_baseline` now require COMPLETED evidence, not merely attempted evidence, to claim `assessed`/measured.** The shared `hasCompletedEvidence` predicate (`src/lib/ungraded-display.ts`) replaces a bare `checks.length > 0`/`isMeasured` check at all three call sites, so an all-transient scan (every check timed out or errored) abstains the same way a zero-check scan does, instead of reading as fully assessed. Each surface now gives the all-transient case its own truthful "attempted, none completed" caveat rather than reusing the "no checks ran" wording written for a domain that never resolved — including `prioritize_portfolio_leads`' per-lead prose and the structural `caveatKind` discriminant it threads from `map_registrar_products`' product-report `caveatKind`, and the `justifyingGap` strings on the wire. `generate_fix_plan` also stops manufacturing remediation actions from transient check-error findings ("Fix DMARC: DMARC check error — Check failed: ...") when nothing completed — `actionableFindings` is now empty, not populated from findings that only describe the measurement failure itself.

### Added

- **Every scan now reports its own coverage.** `ScanScore.evidence` and `StructuredScanResult.evidence` carry `{ attempted, completed, ratio }` on **every** result, graded or not, so a report reader can judge how much was actually measured rather than inferring it. It reaches MCP clients through `structuredContent`; the scan-shaped tools publish no `outputSchema`, so the addition cannot fail validation. The text report and `batch_scan`'s full format name the gap explicitly ("Checks completed: 14/19").

### Changed

- **BREAKING (`@blackveil/dns-checks` 1.5.4 → 1.6.0): `ScanScore.overall` is now `number | null` and `ScanScore.grade` is `string | null`.** `ScanScoreSchema` is widened in lockstep, so runtime validation accepts an ungraded result. A new `isGraded(score)` type guard is exported from `@blackveil/dns-checks/scoring` — narrow with it and **abstain**; never substitute a default. `PARITY_CORPUS_VERSION` moves to `1.6.0` in lockstep with the package version, which also invalidates every pre-existing scan cache key (`src/lib/cache.ts`), so no cached old-shape result can be read back.
- **The `'N/A'` grade sentinel is retired.** `scan_domain`'s three degraded paths (NXDOMAIN, unresolvable/DNSSEC-bogus zone, scoring-bundle failure) emitted `grade: 'N/A', overall: 0`; they now emit `grade: null, overall: null`. `null` is the single representation of "not graded", and a single exported `UNGRADED_DISPLAY = 'not measured'` token is the single rendered form. Locked in by `test/audits/ungraded-representation.audit.test.ts`.
- **BREAKING (`@blackveil/dns-checks` 1.6.0 → 1.7.0): `ScanScore` gains a required `evidence` field**, plus optional `evidenceInsufficient` / `evidenceNote`. `ScanScoreSchema` accepts all three but marks them **optional** — strict producer, tolerant reader — so a consumer vendoring an older copy is not rejected at runtime. `PARITY_CORPUS_VERSION` moves to `1.7.0` in lockstep with the package version, which also invalidates every pre-existing scan cache key a second time (`src/lib/cache.ts`); no cached pre-gate or pre-`evidence` result can be read back, so no data migration is required.
- **BREAKING (consumer semantics): `inconclusiveCategories` is no longer a subset of `notApplicableCategories`; the two are now disjoint.** Any consumer that read `notApplicableCategories` as the union of "not scored" must now read `notApplicableCategories.concat(inconclusiveCategories)`. Both remain `null` in `categoryScores`. The authoritative field documentation is the JSDoc in `src/tools/scan/format-report.ts`.
- **`evidenceNote` on `StructuredScanResult` is non-null only when `evidenceInsufficient` is `true`.** A zero-check scan (never resolved / threw before any check ran) carries `measured: false` with `evidenceNote: null` at the wire layer — the engine-level note for that state still lives in `score.summary`, not in `evidenceNote`, which is reserved for the "attempted something, didn't clear the threshold" case. A consumer explaining an ungraded result must branch on `measured` as well as `evidenceInsufficient`, not read `evidenceNote` alone.
- `SCORING_MODEL_VERSION` → `1.4.0`, because profile _detection_ changed (see the `failureRatio` correction above). A report consumer can use this stamp to detect that two scans of the same domain ran under different scoring policies.
- **Grade cut-points, grade bands, category weights, profile weights, tier split, severity penalties and the check matrix are all unchanged.** Both grade scales are unchanged: the canonical 9-band `scoreToGrade` and the NIST 6-band `nistScoreToGrade` at the `displayGradeFor` chokepoint. This change alters only _whether_ a grade is emitted or can be absent, never what an emitted grade means. A domain whose checks all completed scores exactly what it scored before — measured and reported at implementation time.
- **The scoring-profile signal string now reads `>N% of measured checks failed`** (was `>N% checks failed`) — the denominator is measured checks only, matching the `failureRatio` correction above. Customer-visible: this string appears in `scoringSignals` on a graded result.
- **`batch_scan`'s per-domain prose distinguishes "evidence insufficient" from "not measured".** A domain whose scan attempted checks but fell under the evidence-sufficiency threshold now renders `evidence insufficient (N/M checks completed)`; a domain that was never measured at all (invalid input, budget exhaustion, a throw before any check ran) keeps the plain `not measured` line — the two previously collapsed into the same wording. The product-report type gains a required `caveat: string | null` + `caveatKind: 'never_ran' | 'all_transient' | null` pair; The lead type gains the same `caveat` / `caveatKind` pair threaded straight from the producer. Both are additive on the wire.
- **The evidence-sufficiency threshold read is hardened against malformed config.** A non-finite `thresholds.evidenceSufficiency` override (`NaN`, `±Infinity` — e.g. from a consumer's own coercion bug) now falls back to the default threshold instead of propagating into the `[0, 1]` clamp, where it would have ungraded every scan (`ratio >= NaN` is `false` unconditionally). Out-of-range values (`60` instead of `0.6`, an operator's percent-not-ratio typo) clamp to `[0, 1]` even when a caller hand-builds a `ScoringConfig` and passes it straight to `computeScanScore`, bypassing the `parseScoringConfig` clamp that only runs for `SCORING_CONFIG` env-parsed configs.
- **Version bump (at release cut).** Root `package.json` must move 3.36.0 → 3.37.0 alongside the `@blackveil/dns-checks` bump when the release is cut (the bump is operator-gated and is not made on this branch). This is load-bearing, not cosmetic: `buildScanCacheKey`/`buildCheckCacheKey` embed both `SERVER_VERSION` and `DNS_CHECKS_VERSION`, and `cacheGet` is an unchecked cast over KV — without the root bump, a cached pre-release `{overall: 0, grade: 'N/A'}` scan could in principle resurrect and render as a confident `0/100 (N/A)` rather than `not measured`. The `dns-checks` half of the key already changed in this release; the root bump closes the other half.

### Cross-repo

- **`bv-web-prod` must re-vendor the `@blackveil/dns-checks` tarball at 1.7.0** and absorb, beyond the nullable `ScanScore.overall` / `.grade` already tracked above: (a) the required `ScanScore.evidence` field (optional `evidenceInsufficient` / `evidenceNote`) and (b) the `inconclusiveCategories` / `notApplicableCategories` disjointness — a consumer reading `notApplicableCategories` as the union of "not scored" must switch to `notApplicableCategories.concat(inconclusiveCategories)`. Its `parity.contract.test.ts` will fail on drift until it does. Approved by the operator ahead of this change; tracked as a follow-up issue on that repo — it cannot be verified from this repo. Consolidated compatibility note for that re-vendor, covering every wire-shape change in this release:

  **Removed — silent `undefined` for existing consumers:**
  - The lead report's `summary.ungradedDomains` — **REMOVED**, replaced by two fields that split the state it conflated: `summary.unassessedDomains` (no checks ran at all) and `summary.unscoredDomains` (checks ran, but the scoring bundle failed). A consumer still reading the old field name gets `undefined` — rendered as a blank or `NaN`, not a loud failure. This is the one item on this list that fails silently; update it first.

  **Type widened (`number` / `string` → nullable, or `boolean` → nullable):**
  - `ScanScore.overall`: `number` → `number | null`; `ScanScore.grade`: `string` → `string | null` (the SSOT change itself — everything below follows from it).
  - `compare_baseline`'s `passed`: `boolean` → `boolean | null`, plus a new `inconclusiveRules` field — an unmeasured domain now returns INCONCLUSIVE rather than a coerced pass or fail.
  - `analyze_drift`'s JSON-baseline `grade` fields narrow to the nine canonical grade letters (no longer an arbitrary string, and `'N/A'` no longer appears); a `NaN`/ungraded delta now classifies as `'inconclusive'`, not `'stable'`.
  - `ComplianceFrameworkSummary.percentage`: `number` → `number | null`; the denominator changed from `totalControls` to `assessedControls` (over-claim direction for a partially-assessed framework — e.g. a domain measuring only SPF now shows NIST 800-177 at 100% (1/1) with `notAssessed: 7`; read `percentage` together with `notAssessed`, never alone).
  - `FixPlanResult.maturityStage`: `number` → `number | null`.
  - Lead `gapSeverity`: `number` → `number | null`.

  **Shape narrowed for a state that used to over-report:**
  - `compare_domains`' `categoryComparison` is now `Array<{ category, scores: Record<string, number | null> }>` (was `Record<string, number>`), and its `scores` map is keyed by the MEASURED domains only. A domain that was never measured no longer appears as a key at all (it used to appear with a fabricated `0` in every category), and a not-applicable category now carries `null` instead of `0`. A consumer that charts these values must skip `null`; a consumer that assumed every compared domain appears in every category map must read the keys it is given. `commonGaps`/`uniqueGaps` change accordingly — they no longer name an unmeasured domain, and they no longer omit a measured domain's real deficiency.
  - `map_registrar_products`' product-report `recommendations` still always carries the four products in fixed order, but when `assessed` is `false` the three scan-driven entries are now `recommended: false, priority: 'none'` with a `"… not assessed — no checks ran"` gap (they were `recommended: true, priority: 'low'`, derived from non-observation), so `recommendedCount` is `0` rather than `3` for such a domain. A consumer counting `recommended` entries as a sales surface will see those domains drop out — which is the intent. The registry-lock product entry is unaffected: it rests on RDAP evidence fetched independently of the scan.

  **Value change only (type was already nullable):**
  - `StructuredScanResult.maturityStage` — now actually `null` for any degraded/unmeasured scan. Previously hardcoded `0` ("Unprotected", a real posture verdict) despite the field's pre-existing nullable type.

  **New members / fields (additive):**
  - `ComplianceMapping.status` gains a fourth member, `not_assessed` (zero check evidence for a control, distinct from a real `fail`).
  - `ComplianceFrameworkSummary` gains `notAssessed`, `assessedControls`.
  - `ComplianceReport`, `FixPlanResult` gain `assessed: boolean`, `caveat: string | null`.
  - The product report gains `assessed: boolean`.
  - Each lead gains `assessed: boolean`, `graded: boolean`.
  - The lead report gains `caveat: string | null`.
  - `batch_scan` / `StructuredScanResult` gain an always-present `measured: boolean`.
  - `ScanScore` gains a required `evidence: { attempted: number, completed: number, ratio: number }`, plus optional `evidenceInsufficient: boolean` / `evidenceNote: string`. `StructuredScanResult` mirrors `evidence` and `evidenceInsufficient` (always present) and `evidenceNote` (non-null only when `evidenceInsufficient` is `true`).
  - The product report gains `caveat: string | null` and `caveatKind: 'never_ran' | 'all_transient' | null`. Each lead gains the same `caveat` / `caveatKind` pair, threaded straight from the producer.

### Notes on two deliberate departures from the design document

- `computeScanScore([])` now returns `overall: null, grade: null, evidenceInsufficient: true` (was seeded `100 / 'A+'`). Per DD1 as overridden: the spec's literal reading governs — a published SSOT must not hand the best possible grade to a caller that submitted zero evidence. BREAKING for any external consumer that relied on seeded-100-for-empty; call this out on its own line in the bv-web-prod compat note.
- Spec §D2.6 said `failureRatio` should switch to counting `checkStatus === 'timeout' | 'error'`. That would redefine it as the _transient_ rate and stop the `minimal` profile ever firing for the fully-measured, genuinely-failing domains it exists to grade. The exclusion form above fixes the stated defect with a blast radius that is provably zero for any scan whose checks all completed.

## [3.36.0] - 2026-07-26

Four scanner defects surfaced by a live scan of `bnz.co.nz` (2026-07-26). Each was root-caused at source and covered by a regression test. `@blackveil/dns-checks` moves from 1.5.3 to 1.5.4 (composite-scoring fix, parity corpus version in lockstep).

### Fixed

- **Composite `scan_domain` awarded phantom `100`s for categories the scan roster never ran (`@blackveil/dns-checks` 1.5.4).** A scored category that the composite scan never measured (e.g. `lookalikes`/`shadow_domains`, which are surfaced only by the dedicated deep-scan tools) defaulted to `?? 100` in the weighted core/protective accumulation, silently awarding full unearned protective credit and inflating the overall score. The seed-to-100 loop is removed; a never-run core/protective category is now excluded from `categoryScores` AND renormalized out of the tier weight (treated exactly like an inconclusive check), so the composite reflects only what was actually measured. Per-check parity is unchanged — only the composite aggregation moves. Measured on a 17-check web scan: composite `overall` drops 1–2 points only for domains carrying a real protective deduction (0 when protective is perfect); no sampled scenario crossed a grade band.
- **`check_shadow_domains` emitted a hardcoded "unregistered" verdict that contradicted positive registration evidence.** An unregistered brand variant was reported from an inline placeholder (`ns:[], mx:[], hasSpf:false, dmarcPolicy:null`) without ever probing the residual variants, so a variant with genuine registration signal (its own MX + SPF but no apex A/NS — e.g. a mail-only label) was still labelled "unregistered." Residual variants now get a full timeout-bounded probe; a variant with registration evidence is classified from its real records, and only a variant with no evidence keeps the "unregistered" info finding — with its true `hasSpf`/`mx`/`ns`/`dmarcPolicy` metadata.
- **Deep brand-domain discovery could hang ~7 minutes and then be force-failed by the watchdog before its terminal D1 write flushed.** The brand-audit queue consumer's in-isolate abort budget was pinned to the full `300000ms` platform CPU cap, leaving no headroom for the terminal status write — the isolate was killed before the "done" row committed, so the watchdog reported "consumer cap did not flip status." The message-processing budget is now derived as `PLATFORM_CONSUMER_CPU_CAP_MS - BRAND_AUDIT_TERMINAL_WRITE_HEADROOM_MS` (270000ms), reserving 30s for the terminal write to land inside the cap. The chaos test now asserts the headroom invariant rather than the raw cap constant.

Patch release for honest handling of unmeasured tenant results and non-apex DNS zone-resolution edge cases. `@blackveil/dns-checks` moves from 1.5.2 to 1.5.3 with the parity corpus version kept in lockstep.

### Fixed

- **DLQ rows were scored `0`, dragging every cycle's `mean_score` down.** `writeDlqRow` (`src/tenants/queue-consumer.ts`) persisted a hardcoded `score: 0` for a domain that timed out or exhausted its retries. That domain was never measured, so `0` reported it as a genuinely catastrophic score — and because `0` is not null, it also survived any null-skipping filter downstream. DLQ rows now write a null score, matching every other unmeasured row. The domain still appears in the cycle via its `queue_dlq` finding and its `grade_dist` `unknown` bucket.
- **`/report/:cycle_id` counted unmeasured domains as zeros.** The cycle mean was `scanRows.reduce((acc, r) => acc + (r.score ?? 0), 0) / scanRows.length`, so any row without a score (a DLQ row, or one written before the `scanResultCapture` fix) was averaged in as a 0 rather than excluded. `mean_score` is now computed over measured rows only, and the summary gains **`measured_domains`** so the denominator is visible instead of inferred. **Response-shape change for consumers:** `mean_score` is now `number | null` — it is `null` when no row in the cycle carried a score, because `0` would be a fabricated result for a cycle that measured nothing.
- **CAA and DNSSEC could score a false deficiency after an inconclusive non-apex zone walk.** When authoritative-zone discovery returned `delegationStatus: 'unknown'`, CAA could report a missing policy and DNSSEC could evaluate the literal subdomain as unsigned. Both now return the canonical score-excluded `checkStatus: 'error'` shape without issuing follow-on record queries.
- **The RFC 8659 CAA climb could cross its registrable-domain floor if handed an unnormalized label.** Ancestor traversal now starts from the normalized `ZoneContext.scannedLabel` and stops before any candidate shorter than the registrable floor, so a case or trailing-dot mismatch cannot trigger a bare-TLD query.
- **Non-apex DNSSEC attribution could carry misleading source metadata.** `dnssecSource: 'domain_configured'` is now attached to an actual DNSSEC verdict or audit finding rather than the leading “posture inherited from zone apex” note, keeping the evaluated apex configuration distinct from the scanned label’s inheritance relationship.
- **Documented non-apex subrequest overhead for Free-plan self-hosters.** The `scan_domain` operating note now calls out the bounded NS walk, CAA climb, and apex DNSSEC evaluation that can bring deeply nested labels close to the 50-subrequest ceiling.

## [3.35.0] - 2026-07-26

Three "silently empty" defects of one shape — a consumer reading a field or hook the producer never populates, with tests that fabricated the missing shape and so passed while production returned nothing. Plus the dependency work that unblocked the `contract` CI gate, red on `main` since 2026-07-23.

Production dependencies moved: `hono` 4.12.30 → 4.12.32 (includes the honojs/hono#5161 prototype-pollution hardening; verified against our usage — we do not use `streamSSE`, `secureHeaders`, or `parseBody`) and `tldts` 7.4.8 → 7.4.9 (Public Suffix List refresh, which feeds `resolveZoneApex` and the PSL-bounded NS walk). No scoring-model or tool-surface change; `@blackveil/dns-checks` stays at 1.5.2.

### Fixed

- **`/internal/tools/batch?format=structured` returned the MCP frame instead of the payload for custom-shape tools.** The batch door only unwrapped results captured through `resultCapture` (the `check_*` cohort) and fell through to the MCP-framed tool result for everything else, so a batched `scan_domain` / `explain_finding` / `compare_baseline` / `get_benchmark` yielded `{ content, structuredContent }` under `result` while a batched `check_*` yielded a bare payload. One `payload.result` read could not serve both. The batch door now falls back to `structuredContent` exactly as the single-call door does, so `result` is the payload for every tool on both doors. **Response-shape change** for structured batch callers of those four tools: `result` is now the report itself rather than a wrapper around it (`result.structuredContent` → `result`); `check_*` batch results are unchanged. `test/internal.spec.ts` gains a cross-door parity test asserting the two doors agree on the payload shape for the same tool. Also corrects the stale claim in `docs/design/agent-chat-tool-allowlist.md` that these tools fall through to MCP-framed content under `format=structured` — untrue for the single-call door since its fallback landed, and now untrue for the batch door too.

### Security

- **Cleared the 5 high-severity dev-dependency advisories failing the `contract` CI gate.** `ci-contract.yml` runs `npm audit --audit-level=high` (dev deps included, unlike `security.yml`'s production-only `--omit=dev`) and had been red on `main` since 2026-07-23 on `sharp <0.35.0` (GHSA-f88m-g3jw-g9cj — inherited libvips CVE-2026-33327/33328/35590/35591) reaching the tree via `miniflare` → `wrangler` / `@cloudflare/vitest-pool-workers`, plus `brace-expansion <=5.0.7` (GHSA-mh99-v99m-4gvg) via `eslint` → `minimatch`. `npm audit fix` alone could not resolve it: the fixed `wrangler@4.114.0` declares `peerOptional @cloudflare/workers-types@^5.20260722.1` and the root pinned that package exactly at `5.20260721.1`, so the upgrade dead-locked on ERESOLVE. Bumping the pin to `5.20260724.1` unblocks it. Resulting moves are all semver-compatible and dev-only — `wrangler` 4.112.0 → 4.114.0, `miniflare` 4.20260714.0 → 4.20260722.0, `@cloudflare/vitest-pool-workers` 0.18.6 → 0.18.8, `workerd` 1.20260714.1 → 1.20260722.1, `sharp` 0.34.5 → 0.35.2, `brace-expansion` 5.0.7 → 5.0.8 — with no change to any production dependency and no `--force`/major upgrade. `npm audit --audit-level=high` now reports 0 vulnerabilities.

### Changed

- **Lockfile records the real `packages/dns-checks` workspace version.** The root `package-lock.json` still recorded `packages/dns-checks` at `1.5.0` after the 3.34.1 release bumped that workspace to `1.5.2`; `npm install` corrected it. Cosmetic — the root dependency range is `^1.0.4`, satisfied either way — but it kept the lockfile disagreeing with `packages/dns-checks/package.json`.

### Fixed

- **Tenant scans persisted null score/grade/findings on every run.** Both tenant scan paths (`src/tenants/queue-consumer.ts`, `src/tenants/routes.ts`) subscribed to `ToolRuntimeOptions.resultCapture` to collect their `scan_domain` result, but that hook fires only on the single-`CheckResult` `TOOL_REGISTRY` path — `scan_domain` is an orchestrator returning a `ScanDomainResult` and never invoked it. `captured` was therefore null on every scan, so each `scans` row landed with null `score`, null `grade`, null `result_json` and `finding_count` 0, no rows reached the `findings` table, the tenant report endpoint (`SELECT score, grade FROM scans`) had nothing to aggregate, and the Phase-6 fingerprint pre-flight could never find a payload to reuse (it gates on `result_json`). Adds a `scanResultCapture` hook invoked by the `scan_domain` case, plus `src/tenants/scan-snapshot.ts` — a single definition of the compact projection (`score` / `grade` / `maturityStage` / `findings`) that `result_json` is written from and parsed back into, so the two directions cannot drift. `maturity_stage`, previously hardcoded `null`, is now populated. `grade` is the canonical 9-band `ScanScore.grade`; display surfaces derive the NIST letter from the stored numeric score. No migration needed — the column has only ever held nulls.
- **Registrar-complement deep-scan read a field the internal call never emits, so it silently reported nothing.** `runDeepScan` (`src/lib/brand-audit-registrar-deepscan.ts`) unwrapped each internal tool call as `envelope.structured`, but the production `internalCall` closure returns `handleToolsCall`'s MCP result — `{ content, structuredContent?, isError? }`, which has no `structured` field. Every apex therefore resolved to `undefined` and the deep-scan wrote `apexesScanned: 0` with an empty grade distribution instead of failing. Two further shape mismatches on the same path are fixed alongside it: `scan_domain`'s `structuredContent` carries `categoryScores` as plain numbers and **no per-finding array** (only `findingCounts`), so dangling-DNS detail now comes from a `check_subdomain_takeover` call per apex rather than from a `scan.findings` array that never existed; and a `Finding` has no `subdomain` field, so the dangling FQDN + CNAME target are recovered from the finding text. A failed `discover_subdomains` / `check_subdomain_takeover` is now a per-section partial that keeps the apex's posture, and `isError` envelopes are treated as failures rather than zero-value results. Operator-deploy only (requires `BRAND_AUDIT_QUEUE`); BSL self-hosts never reached this path.

## [3.34.1] - 2026-07-24

Follow-up bugfix release to 3.34.0: two non-apex regressions found in review, plus a broader false-positive class where a **transient** query/fetch failure was scored as a real deficiency. All corrections are in `@blackveil/dns-checks` (**1.5.0 → 1.5.2**); apex-domain output stays byte-identical.

### Fixed

- **Transient failures are now inconclusive, not scored (dns-checks 1.5.2).** A thrown DNS query or HTTP fetch (resolver timeout, SERVFAIL, network flake, or an origin 5xx/530) was caught and returned as a **scored** finding, so a healthy domain could receive a false deficiency — `check_ns` fired a CRITICAL "NS query failed", and `check_ssl` scored a temporarily-erroring origin as an HSTS/redirect gap. These paths now return an inconclusive result (`checkStatus: 'error' | 'timeout'` + an INFO "… not assessed" finding), so the scoring engine **excludes and renormalizes** the affected category instead of penalizing it. Applies to `check_ns`, `check_ssl`, `check_dnssec`, `check_mx`, and `check_caa`. Empty-NOERROR "record absent" results are unchanged (a real missing record still scores).
- **MTA-STS false negative on mail-receiving subdomains (dns-checks 1.5.1).** 3.34.0 gated the non-apex MTA-STS summary on a bare `!isApex` and skipped the MX probe, wrongly downgrading a real `medium`/missing-control finding to an INFO "not applicable" on a subdomain that genuinely accepts inbound mail (its own MX, e.g. `mail.acme.com`). Applicability now follows the label's own inbound-mail role (RFC 8461 — always probe MX), not its NS-delegation status.
- **DNSSEC inheritance wording (dns-checks 1.5.1).** The non-apex inheritance note claimed a signed zone unconditionally, contradicting the "DNSSEC not enabled" verdict when the apex is genuinely unsigned; reworded neutrally. No score/missing-control change.

## [3.34.0] - 2026-07-24

Bugfix + scoring release: **non-apex scan targets no longer emit false "missing record" findings**. A subdomain that owns no zone of its own (normal DNS behaviour for undelegated labels — e.g. a Mailgun/SendGrid sending host like `mg.ii.inc`) now inherits its zone apex's DNS posture instead of firing a spurious CRITICAL. Apex-domain scores are byte-identical. Scoring model bumped to **1.3.0**.

### Fixed

- **NS false-positive on non-apex hostnames.** A scanned subdomain with no NS RRset of its own previously produced a CRITICAL "No NS records found" that zeroed the NS category. A new PSL-bounded zone-apex walk (`resolveZoneApex`) resolves the governing zone apex, and the NS check now **inherits the apex's nameserver posture** (INFO, not CRITICAL). A genuinely NS-less apex, a broken/lame delegation, and NXDOMAIN still surface as findings; a resolver timeout during the walk yields an inconclusive (score-excluded) result rather than a false CRITICAL.

### Changed

- **Apex-aware CAA / DNSSEC / MTA-STS.** For a non-apex target: CAA climbs the tree per RFC 8659 (inherits the nearest ancestor's CAA); DNSSEC is evaluated at the signed zone apex; MTA-STS is treated as scope-inapplicable (per-mail-host, not inherited — RFC 8461) rather than a missing control. Apex-domain output is byte-identical.
- **Scoring model → 1.3.0** (`SCORING_MODEL_VERSION`): the missing-control rule and category scoring change for **non-apex targets only**; apex scores and grades are unchanged.

## [3.33.0] - 2026-07-22

Feature + platform release: **session-scoped connector attribution** and **`analyze_drift` argument-forgiveness**, plus a **$0-cost CI/CD pipeline** (approval-gated deploy, self-hosted dogfood scan, cost guard).

### Added

- **Connector attribution via `initialize` `clientInfo.name`** — the `session` `created` analytics event now carries the client-declared name (`blob7`, bounded/normalized, analytics-only — never used for auth). Complements the UA-based `claude_connector` detection from 3.32.0 (#529) to chip away at the residual `unknown` client volume. (#520)
- **`analyze_drift` argument-forgiveness** — `baseline` now defaults to `'cached'` instead of being required, so a bare `{ domain }` call succeeds against the cached baseline. (#520)

### Changed

- **$0-cost CI/CD pipeline.** Approval-gated `deploy-prod.yml` (workflow_dispatch + `v*` tags → `production` Environment reviewer → real `deploy:prod` with the private overlay reconstructed from a secret → live version + scan verify); `dns-security.yml` now runs a **free dogfood scan** with bv-mcp's own scanner (replacing the paid action); a `workflow-cost.audit` guard fails CI on any self-hosted runner or paid marketplace action (`docs/ci-cost-posture.md`); `ci.yml` caches the wasm-pack binary, adds a parallel `fast-checks` job, and skips the full suite on docs-only changes. (#534)

### Dependencies

- `marked` 18.0.5 → 18.0.7; `eslint` 10.6.0 → 10.7.0; `typescript-eslint` 8.63.0 → 8.65.0; `actions/setup-node` v6.4.0 → v7.0.0; Cloudflare dev-dependency group (3 updates). (#513, #514, #516, #517, #518)

## [3.32.0] - 2026-07-21

Analytics & observability release from an MCP analytics/usage review — **relights the silently-dead alerting + admin analytics reader**, adds **remote-connector client detection**, an **actionable paid-gate CTA**, and an **honest per-tool error metric**.

### Fixed

- **Analytics Engine reader queried the wrong dataset.** `src/lib/analytics-queries.ts` sent `FROM MCP_ANALYTICS` (the Worker _binding_ name) to the AE SQL API, which resolves by _dataset_ name (`bv_dns_security_mcp`). Every read returned 0 rows, silently: all six 15-min cron alerts never fired, and every `/internal/analytics/*` endpoint returned empty — including `/internal/analytics/geo`, which bv-web-prod's admin dashboard reads (it had been rendering placeholder `representative` data). Now env-driven via `ANALYTICS_DATASET` (default `bv_dns_security_mcp`, validated), with a CI regression guard and a log-only reader-blind self-check. (#528)

### Added

- **`claude_connector` client detection** — the Anthropic-hosted remote MCP connector (`Claude-User` UA), previously the bulk of traffic mislabeled `unknown`. Classified as an interactive client (compact output). (#529)
- **`data.upgrade.cta`** on the gated-tool 403 upgrade envelope — a ready-to-display upgrade prompt so a client needn't parse the prose `error.message`. Price/plan-name-free; reuses existing operator-owned URLs. (#530)
- **Honest per-tool error metric** — `queryErrorRate` / `queryTierErrorRate` split pre-dispatch input-validation rejections (`input_errors`, no domain dispatched) from real tool failures (`real_errors` / `real_error_pct`); `error_pct` retained for back-compat. (#532)

### Security

- `npm audit fix` for the `brace-expansion` ReDoS advisory (GHSA-3jxr-9vmj-r5cp), a transitive dev-dependency (lockfile-only). (#531)

## [3.31.2] - 2026-07-20

Patch release: **RDAP `rdap_lookup` WHOIS-fallback now surfaces registration dates + registrant privacy** (no new tools, schema, or API surface).

### Fixed

- `rdap_lookup` previously extracted only the registrar from the WHOIS fallback (used when RDAP returns HTTP 530 or the TLD has no RDAP server, e.g. `.co` / `.nz`), silently dropping the creation/updated/expiry dates and registrant-privacy state present in the same response. The WHOIS-fallback parser (`packages/dns-checks/src/whois/parse.ts`, threaded through the `bv-whois` shim and `check-rdap-lookup`) now parses Created/Updated/Expires across common label variants plus registrant org + privacy-redaction state, normalizes dates to ISO where parseable, and the RDAP-failure primary finding no longer reports "Registration data unavailable" when WHOIS answered. Fail-soft and deterministic. (#526)

## [3.31.1] - 2026-07-17

Patch release: **unread-fetch-body and log-volume fixes** from a review of production Workers Observability logs/analytics (no new tools, schema, or API surface).

### Fixed

- **"A stalled HTTP response was canceled to prevent deadlock"** (~10 occurrences/week in prod). Several early-return/race-loser fetch call sites checked `response.status`/`.ok`/`.headers` without ever reading or cancelling the body, holding the underlying connection open until the platform force-cancelled it. Fixed the shared `withRobotsGate` helper (`packages/dns-checks/src/robots-gate.ts`, independently instantiated by `check_http_security`/`check_bimi`/`check_mta_sts`/`check_ssl`/`check_subdomain_takeover` — the highest-frequency contributor since most scanned domains lack or block `/robots.txt`); `check_http_security`'s `TOTAL_BUDGET_MS` timeout, which now aborts the losing fetch via `AbortController` instead of merely out-racing it, and drains discarded redirect-hop and dual-HEAD-probe bodies; `get_domain_rank`'s C1-benchmark timeout race; and three smaller `if (!resp.ok) return ...` sites in `check_dnssec`, `check_lookalikes`, and `check_agent_discovery`.
- **"Log size limit exceeded: More than 256KB..."** (~30 occurrences/week on the `bv-scanner-queue` tenant-scan queue). `scan_domain`'s success log unconditionally serialized the full ~19-category `CheckResult[]` (every finding + metadata) on every call; a single queue invocation processing a whole `MessageBatch` of domains stacked N domains' full results against the Workers 256KB-per-invocation log cap. Replaced with a small summary (`grade`/`overall`/`cached`/`categoryCount`/`findingCount`), matching the pattern `batch_scan` already used.

## [3.31.0] - 2026-07-16

Minor release: **checkout exit-door + INERT enumeration entitlement gate** — the D1/D2 monetization surface from the commercialization review. Paywall (403) and free-tier volume (429) responses now carry a structured `error.data.upgrade` affordance with a self-serve-vs-sales channel partition ("money alone never opens the enumeration surface"); the D2 contract-flag gate ships wired-but-dormant (default OFF).

### Added

- **Contract-flag gate scaffold (D2, INERT — default OFF).** Wires the bv-mcp half of the developer-tier carve-out: with `ENFORCE_CONTRACT_FLAG_GATE=true`, enumeration/recon tools (the `CONTRACT_FLAGGED_TOOLS` set = the enumerable-recon partition) require an explicit per-contract `contractFlag` JWT claim, not merely a paid tier — a `developer` caller without the flag gets the same sales-channel 403 as an unpaid caller (`owner` bypasses). Default OFF is a true no-op (proven by test): a `developer` claim keeps unlocking the gated set exactly as today until the operator activates the gate **together with** the bv-web-prod claim-emission carve-out. Pure decision fn `contractFlagBlocks()`; `TierAuthResult.contractFlag` read from the JWT; threaded via `ExecuteMcpRequestOptions.contractFlagGateEnabled` at all 3 execute-path sites. Closes the "$49 buys 500/day of `discover_subdomains`" hole once activated.

### Changed

- **Paywall (HTTP 403) responses now carry a structured `error.data.upgrade` affordance** instead of a hardcoded pricing URL in prose. The gated set is partitioned by upgrade **channel**: a small curated self-serve set (`batch_scan`, `compare_domains`) routes to self-serve checkout (`/pricing`); every enumerating recon/OSINT/brand-discovery tool routes to a vetted **sales** channel (`/contact`) — money alone never unlocks the enumeration surface. `resolveUpgradeChannel` **default-sales**, so a newly-added gated tool can never silently become self-serve-unlockable; `ENUMERABLE_RECON_UPGRADE_TOOLS` is derived (`gated − self_serve`) so there is no second list to drift. The human message is now price-free. Pinned by the new `upgrade-channel-ssot` audit (partition + disjointness + union + enumerator name-pattern tripwire). `jsonRpcError` gained an optional spec-compliant `data` member (omitted when absent — existing call sites byte-identical).
- **Free-tier volume-limit (HTTP 429) responses now carry the same `error.data.upgrade` affordance** on the personal daily ceilings a paid upgrade removes — per-IP daily, per-tool daily, and the distinct-domain cap — always the **self-serve** channel (`isVolume429`). The human prose is unchanged (additive machine field only); the abuse/capacity limits (per-minute, `force_refresh` sub-limit, global daily capacity) and the authenticated per-tier daily (developer→enterprise is sales-led) deliberately do **not** carry a buy affordance.

## [3.30.0] - 2026-07-16

Minor release: **brand-audit PDF delivery finally works + Cloudflare KV TTL correctness sweep** (findings from a full Cloudflare-docs SDK review).

### Added

- **Authenticated PDF download route `GET /reports/:auditId/:target(.pdf)`.** Streams rendered brand-audit PDFs from R2 under the same bearer credential as the MCP tools, owner-scoped via a D1 join (wrong owner or unknown id → indistinguishable 404, mirroring `brand_audit_get_report`'s ID-enumeration defense). Replaces the never-functional signed-URL path shipped in v2.20.0: the Workers R2 binding has no `createSignedUrl` API (presigning requires S3 credentials), so `pdfUrl` had been silently `null` in production and rendered PDFs were unreachable. `brand_audit_get_report` now returns this route as `pdfUrl` (absolute when the public origin is known via the new `publicOrigin` runtime option; relative on the internal path), and existing PDFs in the bucket become retrievable with no backfill.

### Fixed

- **Sub-60s KV `expirationTtl` values no longer rejected by Cloudflare KV** (KV throws on `expirationTtl` < 60; every affected write failed and was silently swallowed by fail-open error handling):
  - Per-IP minute/hour rate-limit counters (`rate-limiter.ts`) used remaining-window TTLs as low as 1s — the minute-counter write failed on essentially every call in the KV fallback path behind the QuotaCoordinator DO. Now clamped to the KV minimum (window-numbered keys make the floor inert).
  - The cross-isolate advisory IP lock used a ~1s TTL, so the lock never persisted — advisory locking was dead code since introduction. Now uses the 60s minimum; the `finally`-block delete remains the real release.
  - The `runWithCache` stampede sentinel used a 10s TTL, so cross-isolate stampede dedup never worked. Now 60s (explicit deletes remain the cleanup; the TTL is crash-GC only).
  - The monthly brand-audit quota counter could compute a sub-60s TTL in the final minute of a month.
  - `cacheSet` now handles sub-60s TTLs centrally: `ttlSeconds <= 0` skips caching entirely (the osint/bucket `*_start` tools pass 0 by design), and 0–59s TTLs (status/findings pollers use 15–30s) are honored in-memory only rather than failing the KV write — clamping them up into KV would serve staler data than the caller asked for.
- **`brand_audit_get_report` no longer reports `pdfPending: true` for `format=json` audits** — the PDF queue fanout only runs for `markdown`/`both`, so json-format callers were being told to poll for a PDF that would never exist.
- **Score-stability chaos testing now fails closed and speaks current Streamable HTTP.** The production harness negotiates MCP `2025-06-18`, parses both JSON and SSE tool responses, consumes structured scan results, reports transport/tool failures with useful context, and returns non-zero when any domain errors instead of falsely declaring `0 stable` successful. Explicit domain files are validated and deduplicated without silently falling back to unrelated defaults.

### Removed

- `src/lib/r2-signed-url.ts` and its test — built against the non-existent `R2Bucket.createSignedUrl` API (the test mocked the method into existence).

### Tests

- New `test/report-download.spec.ts` covering owner scoping, `.pdf`-suffix/case normalization, missing-object and malformed-input 404s, and response headers.
- Rewrote the KV TTL specs (`rate-limiter-ttl`, `cache`, `rate-limiter`) to assert the 60s clamp instead of codifying the invalid sub-60 values real KV rejects.
- Added regression coverage for JSON/SSE parsing, negotiated request headers, structured scan extraction, malformed-response diagnostics, error exit codes, domain-file validation, deduplication, and exact default-domain counts.

## [3.29.10] - 2026-07-13

Patch release: **MCP transport and target-response hardening**.

### Security

- **MCP Streamable HTTP protocol enforcement hardened.** Post-initialization requests carrying an invalid or unsupported `MCP-Protocol-Version` now return HTTP `400` instead of being accepted with an observation-only warning. Notifications are still JSON-RPC fire-and-forget messages, but their HTTP requests must carry the assigned `Mcp-Session-Id`: a missing session returns `400`, and an expired or explicitly terminated session returns `404`. This supersedes the observe-only compatibility posture documented for #367.
- **Browser MCP preflight coverage completed.** The MCP CORS allow-list now includes `MCP-Protocol-Version` and `Last-Event-ID`, allowing conforming browser clients to send the negotiated version and resume SSE streams without failing preflight.
- **Target-controlled response bodies are byte-bounded.** Direct crt.sh fallback responses are capped at 5 MiB before JSON parsing, and WAF challenge fingerprinting reads at most 64 KiB of target HTML. The shared response-body reader now enforces an exact byte ceiling without retaining an extra stream chunk; bodies exactly equal to the cap remain valid.
- **Registrar-complement report identifiers now use Web Crypto.** Report IDs retain their timestamp prefix but replace `Math.random()` with 128 bits from `crypto.getRandomValues()`.

### Tests

- Added red/green regression coverage for protocol-version rejection, notification session enforcement, MCP CORS headers, cryptographic report IDs, oversized crt.sh responses, strict stream-byte limits, exact-cap acceptance, and bounded WAF body reads.

## [3.29.9] - 2026-07-11

Patch release: **honest scanner identity + real robots.txt enforcement** across all target-facing checks.

### Fixed

- **`@blackveil/dns-checks` (1.5.0): all target-facing checks (SSL, HTTP security, BIMI, MTA-STS, subdomain takeover) now send one consistent, real User-Agent (`BlackVeil-Security-Scanner/1.0`) and honor a target's `robots.txt` before fetching — see `/bot-policy` on blackveilsecurity.com.** Previously the published bot-policy page described a scanner identity and opt-out mechanism that didn't match live traffic: the actual UA strings in production differed from what was documented, the claimed version was fabricated, and nothing in the codebase ever read or honored a target's robots.txt — the documented opt-out could not work. A shared `withRobotsGate` fetch wrapper (new `robots-gate.ts`) now gates every real network fetch these five checks make — at the package level for SSL, HTTP security, and BIMI (`checkSSL`/`checkHTTPSecurity`/`checkBIMI`), and at the MCP tool wrapper for all five (including MTA-STS and subdomain takeover, whose package functions were unchanged). A robots.txt-disallowed target either excludes the whole check category (SSL, HTTP security, MTA-STS — no independently-scoreable signal survives), adds a neutral zero-penalty `info` finding (BIMI — its other DNS-derived findings still apply), or is silently skipped with no finding at all (subdomain-takeover's existing catch-all) — never a false pass or an unfair penalty. (#509)

## [3.29.8] - 2026-07-08

Patch release: **security-hardening pass** + a 4-PR audit-remediation batch covering alerting, quota/log hardening, data-subject erasure, and operator documentation.

### Fixed

- **Log redaction, M365 logging, async recon ownership, and deploy-time production security checks hardened.** Improved tenant queue durability, scheduler limits, health-binding visibility, tail-exception alerting, and schema indexes. Updated public auth/runbook docs; added focused audit, regression, and chaos coverage. (#493)
- **The fatal-Worker-exception alert could never fire.** The tail-exception Analytics Engine query filtered `blob1` (colo) instead of `blob2` (outcome) and summed the wrong column; the unit test asserted the same wrong blob. Corrected the query and its test. (#494)
- **`userAgent`/`domain` were logged unsanitized.** `logEvent` sanitized only `details`/`error`; top-level `userAgent` and `domain` could carry control characters/ANSI sequences into Workers logs. Both now route through the same sanitizer. (#495)

### Added

- **Alerting-pipeline watchdog.** When the 15-minute analytics-alerting cron's own Analytics Engine queries fail (e.g. an expired `CF_ANALYTICS_TOKEN`), a self-alert now pages through the configured webhook instead of failing silently — previously that failure mode disabled every threshold alert with only a log line. (#494)
- **`GLOBAL_DAILY_TOOL_LIMIT` env override wired to a live effect.** `parseGlobalDailyLimit()` existed and was unit-tested but had no runtime call site — the global unauthenticated daily quota was un-overridable without a code deploy. Wired through all 4 call sites (the `/badge` route + 3 `executeMcpRequest` construction sites); guarded by a source-grep audit test. Backward-compatible: unset resolves to the same 500,000 constant as before. (#495)
- **`POST /internal/analytics/erase` — data-subject erasure endpoint.** Strict-gated (same bearer gate as `/internal/analytics/forensics`), deletes `mcp_access_log` rows by `key_hash`/`ip_hash` with a mandatory, unconditionally-filtered DELETE; self-audits every call to `mcp_access_log_audit` (the audit trail itself is never a deletion target). Closes the gap where the scheduled retention purge was the only removal mechanism, with no way to erase a specific caller's data on request. (#496)
- **Caller-facing privacy disclosure.** `docs/client-setup.md` now documents what's logged at each `ANALYTICS_PII_LEVEL`, the retention default, the Google-DoH third-party fallback for `full`-level PTR lookups, and the new erasure endpoint. (#496)
- **`docs/operator-runbook.md`.** Platform-level procedures: second-operator deploy (overlay reconstruction), `wrangler rollback`, D1 backup/restore (Time Travel + export + a quarterly restore-drill checklist), a spend-monitoring setup checklist, queue dead-letter-queue policy (documents `MCP_ANALYTICS_QUEUE`'s deliberate no-DLQ design vs. optional DLQ setup for the brand-audit queues), R2 report-retention setup, an alerting dead-man-switch checklist, and a secret-rotation quick-reference table. Cross-linked from `docs/tenant-ops-runbook.md`. (#497)

## [3.29.7] - 2026-07-05

Patch release: **TXT rdata UTF-8 decoding fix** + Glama pnpm build contract. Versions the two fixes already deployed to production (Worker Version `a9687cf7`).

### Fixed

- **TXT record data with non-ASCII bytes no longer arrives as mojibake in finding details.** DoH providers emit non-ASCII TXT rdata bytes as RFC 1035 `\DDD` decimal-octet escapes; `unescapeDnsTxt` converted each octet independently via `String.fromCharCode`, mangling multi-byte UTF-8 sequences (e.g. U+202E arrived as three Latin-1 chars, with the C1 middle byte then stripped by the sanitizer). After `\DDD` unescaping, pure byte-per-char strings containing high bytes are now re-decoded as UTF-8 (`TextDecoder` with `fatal: true`); pure-ASCII strings, strings already carrying proper Unicode (> U+00FF), and invalid-UTF-8 byte sequences are returned unchanged. Restored bidi/zero-width codepoints remain neutralized downstream by the `createFinding` structured-string sanitizer. (#488)
- **Glama's pnpm-based build now links the local `@blackveil/dns-checks` workspace instead of resolving a stale published version from the registry.** Added `pnpm-workspace.yaml` (pnpm ignores `package.json` `workspaces`), a `pnpm.overrides` link for `@blackveil/dns-checks`, and the root `build` script now builds `packages/dns-checks` before `tsup` emits the stdio bundle. A new `glama-build.audit.test.ts` locks the contract. (#491)

## [3.29.6] - 2026-07-04

Patch release: **DNSSEC algorithm-mnemonic parsing fix** + tool-result citation link-back + resolver-consistency category label.

### Added

- **Citation link-back on tool results (`source` / `report_url`).** Every domain-bearing, non-error tool result now carries `source` and `report_url` in its `structuredContent`, pointing at the public per-domain scorecard (`https://www.blackveilsecurity.com/security-report/<domain>`). Additive and schema-safe — the keys ride through the `.loose()` CheckResult `outputSchema`, so strict MCP clients still validate; non-domain tools (`domain` undefined) and error results are unaffected. Feeds the public-scorecard SEO / AI-search funnel and mirrors the `source` link comparable hosted scanners return. Single injection point at the central `handleToolsCall` return (`withReportCitation`).

### Fixed

- **DNSSEC chain-walk and DNSKEY-strength tools no longer drop every record from the primary (Cloudflare) resolver.** Cloudflare DoH returns the DNSSEC algorithm field as an IANA mnemonic (`ECDSAP256SHA256`, `RSASHA256`), but the DNSKEY/DS parsers did `parseInt()` on it → `NaN` → the record was silently discarded. As a result `check_dnssec_chain` reported "stopped at com — not signed" for **every** signed `.com` domain (while still returning `passed:true`), and `check_dnskey_strength` produced no findings for signed domains. A shared `parseDnssecAlgorithmToken()` (decimal **or** mnemonic → numeric code) in `@blackveil/dns-checks` now backs both parsers; numeric-format data is parsed byte-identically as before. Package bumped `1.4.0 → 1.4.1` (`PARITY_CORPUS_VERSION` in lockstep; no corpus output changed).
- **`check_resolver_consistency` now reports its findings under its own `resolver_consistency` category** instead of borrowing the scored `zone_hygiene` label (out-of-union standalone label, mirroring `dnssec_chain`).

### Removed

- **Deleted the dead, buggy duplicate `src/tools/dnssec-analysis.ts`** (+ its spec) — it carried the same numeric-only parser bug but had no production importer; the live path is the fixed `@blackveil/dns-checks` copy.

## [3.29.5] - 2026-07-02

Patch release: **cross-repo audit remediation** (#480).

### Fixed

- **`/badge/:domain` now applies the anonymous `/mcp` path's anti-enumeration caps.** The public badge handler enforced only the per-IP + per-tool `scan_domain` daily cap (25/day), skipping `checkDistinctDomainDailyLimit` (the tighter 12 distinct-domains/day speed bump) and `checkGlobalDailyLimit`. An unauthenticated caller could scan up to 25 distinct domains/day via the badge instead of 12, uncounted against the platform-wide global cap. The badge scan now routes through the same distinct-domain and global checks.

### Changed

- **Removed the inert `bv-wasm-core` `initSync` from the worker entry.** No exported WASM function (`estimateTokens`/`checkPermission`/compaction) is called anywhere, so the module-load init only added bundle size and cold-start cost. The crate is retained and documented as an inert staged seam (not deleted; re-wire instructions left at the former call site).

### CI / tooling

- Removed the dead "Update SERVER_VERSION" `sed` step from `publish.yml` (`SERVER_VERSION` auto-derives from `pkg.version`; the pattern no longer matched and was a silent no-op).
- Documented the trade-off of `dangerouslyIgnoreUnhandledErrors` in `vitest.config.mts` (kept — the stderr filter is output-only and cannot replace it — with a proper narrow flagged as follow-up).

## [3.29.4] - 2026-07-02

Patch release: **internal-door brand-audit binding wiring** (#477).

### Fixed

- **`/internal/tools/{call,batch}` now threads `BRAND_AUDIT_DB` / `BRAND_AUDIT_QUEUE` into the tool runtime options.** Only the public `/mcp` path wired them, so the async brand-audit `*_start` tools (`discover_brand_domains_start`, `brand_audit_batch_start`, `register_brand_audit_watch`) invoked over the internal service binding short-circuited to `unprovisioned` with no `auditId` — the caller polled forever and nothing was stored (the same failure mode already fixed for the recon binding). Both bindings are on the same Worker as the public path, so this is a pure code-threading fix; absent on BSL self-hosts the tools still degrade cleanly to `unprovisioned`.

### Changed

- Dev-dependency bumps: `@cloudflare/vitest-pool-workers` 0.16→0.17, `wrangler` 4.105→4.106, `@cloudflare/workers-types`, `typescript-eslint` 8.62.0→8.62.1, `eslint` 10.5.0→10.6.0, `actions/cache` 6.0.0→6.1.0 (Dependabot #468–471).

## [3.29.3] - 2026-07-02

Patch release: **claude.com OAuth connector registration fix**.

### Fixed

- **Dynamic Client Registration now accepts `https://claude.com/...` redirect URIs.** Anthropic's claude.ai → claude.com migration changed the callback URL Claude connectors register (`https://claude.com/api/mcp/auth_callback`), which `OAUTH_REDIRECT_URI_ALLOWLIST` rejected with `400 invalid_redirect_uri` — surfacing to users as "Couldn't register with blackveil-dns's sign-in service." Added an anchored apex `claude.com` pattern (no subdomain wildcard) alongside the existing `claude.ai` entry; lookalike hosts (`claude.com.evil.example`) remain rejected.

## [3.29.2] - 2026-07-02

Patch release: **MCP Streamable HTTP transport spec-compliance** for the `GET /mcp` SSE endpoint.

### Fixed

- **`GET /mcp` content negotiation now honors wildcard `Accept`.** `acceptsSSE` (`src/lib/sse.ts`) did a literal substring match for `text/event-stream`, wrongly returning `406` to clients that send `Accept: */*` or `text/*` (RFC 9110 wildcards that _do_ accept SSE). It now accepts those.
- **`GET /mcp` and `GET /mcp/sse` return `405 Method Not Allowed` (with `Allow`) instead of `406`** when SSE cannot be served, per the MCP 2025-06-18 Streamable HTTP spec (a GET yields an SSE stream or `405`). `405` is the status clients treat as "no SSE here, use POST" and fall back on. No change for compliant clients (those sending `Accept: text/event-stream` still get the stream).

## [3.29.1] - 2026-07-02

Patch release: **OAuth issuer fail-closed hardening** (#472). Versions the security change already deployed on top of 3.29.0.

### Security

- **`resolveIssuerStrict` wired into the two OAuth auth chokepoints** so a request whose `Host` does not match a pinned `OAUTH_ISSUER` is rejected rather than silently normalized to the pinned issuer (closes the "unwired" residual in security-audit item 9). The mint path (`src/oauth/token.ts`) returns `400 invalid_request` instead of baking an anomalous origin into a minted JWT's `iss`/`aud`; the verify path (`src/lib/tier-auth.ts`) lets the existing catch fall through to the static-key path, yielding `401` for a 3-segment JWT. When `OAUTH_ISSUER` is unset (BSL self-hosts) `resolveIssuerStrict` is a no-op that derives the issuer from the request `Host`, so self-hosted OAuth is unaffected. Cloudflare's route binding already constrains `Host` in prod; this is the defense-in-depth layer behind it.

## [3.29.0] - 2026-07-01

Minor release: **partner portal backend prerequisites** (unblocks the deferred bv-web-prod "Penumbra" portal) plus a small info-disclosure hardening. Surfaced by grounding the portal design against the live bv-web-prod codebase.

### Added

- **Internal `?format=structured` now surfaces custom-shape tools' `structuredContent` as top-level `result`** (`src/internal.ts`, `/internal/tools/call`). Previously only CheckResult tools (via `resultCapture`) returned a top-level `result`; custom-shape tools (`prioritize_portfolio_leads`, `map_registrar_products`, `scan_domain`) exposed their report only under `structuredContent`. bv-web's internal door reads `payload.result`, so it would have received `undefined` for those tools. The change is **additive** — the MCP-framed `content`/`structuredContent` fields are preserved, so existing `?format=structured` callers are unaffected; new callers get the report under `result`.

### Security

- **Unknown-tool error message no longer reveals a tool count.** Both the dispatch (`src/handlers/tools.ts`) and the public internal-only rejection (`src/mcp/execute.ts`) previously said "Call tools/list to see all N available tools" using the raw `TOOLS.length` (81). Since the public `tools/list` is 80 (internal-only `map_registrar_products` hidden, 3.27.1), the aggregate count hinted that a hidden tool exists. Both messages now omit the count and stay byte-identical, so an internal-only tool remains indistinguishable from a nonexistent one. `smithery.yaml` and its audit corrected to the public count (80).

## [3.28.0] - 2026-07-01

Minor release: brand-level **portfolio grade rollup** on `prioritize_portfolio_leads` (Spec D backend prerequisite). Unblocks the deferred bv-web-prod partner portal by moving the brand-grade math into bv-mcp so the portal consumes one SSOT-sourced letter instead of forking the scoring engine client-side.

### Added

- **`portfolioGrade` on `prioritize_portfolio_leads`'s report** (`src/tools/prioritize-portfolio-leads.ts`). New optional `PortfolioGrade { grade, weightedScore, contributingDomains } | null` on the lead report, flowing through to `structuredContent` (no handler/schema/tool-count/README change — additive field). Computed by a pure, tested `computePortfolioGrade()`: a per-domain **weighted average of scan scores** (`consolidated` 2×, `shadowIt`/`indeterminate`/`unknown` 1×, `impersonation`/`impersonationSurface` excluded), rounded once, then a single `nistScoreToGrade()` call for the NIST 6-band letter — never averages letters, never forks the parity-guarded band thresholds. Its weighting map is deliberately **distinct** from the existing `OWNERSHIP_MULTIPLIER` (sales-actionability ranking). Domains whose individual `grade` is `N/A` (non-resolving / inconclusive) are excluded from the rollup rather than counted at 0, consistent with the scan-domain aggregator contract. Empty / all-excluded portfolios return `null` (division-safe). Surfaced in the lead formatter (full + compact).

## [3.27.1] - 2026-07-01

Patch release (security): make `map_registrar_products` **internal-only**. It shipped in 3.27.0 as a public, free-tier-callable MCP tool, but it maps domains to a registrar partner's specific commercial products and belongs off the public surface.

### Security

- **`map_registrar_products` removed from the public MCP surface.** New `INTERNAL_ONLY_TOOLS` concept (`src/lib/config.ts`): the tool stays registered in `TOOL_DEFS`/`TOOLS` — still callable via `/internal/tools/*` and internally by `prioritize_portfolio_leads` — but is filtered out of the public `tools/list` and rejected on public `tools/call` with the same unknown-tool result a nonexistent tool returns (no existence leak, no `403`). Rejection is enforced only in `executeMcpRequest` (public `/mcp` path); the internal path is unaffected. Public tool count is now 80 (`TOOLS.length` stays 81); `map_registrar_products` dropped from `FREE_TOOL_DAILY_LIMITS`.

## [3.27.0] - 2026-07-01

Minor release: registrar-partner engagement — domain lock posture + registrar product mapping + sales lead prioritization (Specs A–C). Adds two MCP tools (79 → 81).

### Added

- **`map_registrar_products` — registrar product mapping.** Maps a domain's security gaps to registrar-partner commercial products (registry lock, managed DMARC, digital certificates, DNSSEC) by reading lock posture plus the DMARC/SSL/DNSSEC checks. Standalone `intelligence` tool (`scanIncluded: false`, no scoring impact). Scan and RDAP lookups run in parallel to stay within the tool-call budget.
- **`prioritize_portfolio_leads` — sales lead prioritization.** Ranks a brand portfolio (or an explicit `domains[]` set) into prioritized registrar-partner sales leads by gap-severity × product-fit. Multi-domain, paid-gated (developer+).

### Changed

- **`rdap_lookup` — domain lock posture.** `check_rdap_lookup` now classifies EPP / registry-lock status via `deriveLockPosture` (handles both EPP camelCase and RDAP space-separated status forms) and surfaces `metadata.lockPosture` plus a transfer-driven finding (unlocked = medium; registrar/registry lock = info). Feeds the registry-lock product signal in `map_registrar_products`. No scoring impact (`rdap` is `scanIncluded: false`).

## [3.26.1] - 2026-06-29

Patch release: fix MCP OAuth connector sign-in for clients that assume root-path OAuth endpoints. Some clients (notably Claude Desktop connectors, especially when given a pre-registered OAuth Client ID) skip authorization-server metadata discovery and request the OAuth endpoints at the server origin (`/authorize`, `/token`, `/register`) instead of the `/oauth/`-prefixed paths advertised in discovery. Confirmed in a production tail: Claude Desktop requested `GET /authorize` → 404, which surfaced to the user as "Couldn't connect to the server" / "Couldn't register with BV DNS's sign-in service."

### Fixed

- **Root-path OAuth aliases (`src/index.ts`).** `/register`, `/authorize` (GET+POST), and `/token` now route to the same handlers as their `/oauth/*` counterparts, behind the same `oauthGuarded` gating. Purely additive: discovery-driven clients keep using `/oauth/*`; origin-default clients (Claude Desktop connectors) now work too. No change to the OAuth flow, consent redirect, token issuance, or discovery metadata.

## [3.26.0] - 2026-06-29

Minor release: the customer-facing letter grade on `scan_domain`, `batch_scan`, and `compare_domains` now uses the **NIST-aligned 6-band scale** (A+≥95, A≥90, B≥80, C≥70, D≥60, F<60), matching the BlackVeil web product so a domain shows ONE letter everywhere. **Scores are unchanged** — only which letter a customer-facing scan surface displays. `SCORING_MODEL_VERSION` unchanged, tool count unchanged (79). `@blackveil/dns-checks` bumped to 1.4.0 (additive export).

### Changed

- **Scan-output tools now display the NIST 6-band grade (#461).** `scan_domain` / `batch_scan` / `compare_domains` recompute the displayed letter from the 0–100 score via the new `nistScoreToGrade` at the output chokepoint (`src/tools/scan/format-report.ts`). The engine's canonical 9-band `scoreToGrade` (`score.grade`) is **retained unchanged** for every internal/other consumer — `compare_baseline` grade-ordering, the `/badge` SVG, `analyze_drift`, `map_compliance`, `generate_fix_plan`, and the cohort-percentile math — so policy/comparison semantics and external `@blackveil/dns-checks` lib consumers are unaffected. The degraded `'N/A'` sentinel is preserved.

### Added

- **`@blackveil/dns-checks` exports `nistScoreToGrade`, `NIST_GRADE_THRESHOLDS`, and the `NistGrade` type (1.4.0).** Additive, non-breaking — the canonical 9-band `scoreToGrade` is unchanged. Lets every BlackVeil surface (web + MCP) share one band definition; bv-web-prod pins this via its vendored tarball with a threshold-parity contract test.

## [3.25.4] - 2026-06-25

Patch release: one **server-only** `check_mta_sts` false-positive fix. No `@blackveil/dns-checks` core change, `SCORING_MODEL_VERSION` unchanged, tool count unchanged (79). Normal-corpus scores are unaffected — the new behavior only applies when the MTA-STS policy fetch is intercepted by a WAF.

### Fixed

- **`check_mta_sts` no longer emits a confident `high` "policy file not accessible" on a WAF-challenged policy fetch (#455).** The `mta-sts.<domain>` policy host is often Cloudflare/Akamai-fronted, and the scanner's own probe gets a WAF challenge/block (commonly HTTP 403) while real sending MTAs fetch the policy fine — so a healthy `mode: enforce` policy (e.g. `blackveilsecurity.com`) was falsely flagged. The `check_mta_sts` worker wrapper now detects the interception (reusing the `check_http_security` WAF fingerprint, extracted to `src/lib/waf-detection.ts`) and downgrades the finding to an inconclusive `info` with a fixed `penaltyOverride` (lands ~90 — off the ceiling since the policy is unverifiable, but above a real failure since the `_mta-sts` TXT record was verified). The body sniff is bounded (8 KB) so an attacker-controlled policy host can't force a large-body read. A genuine non-WAF 4xx still surfaces the `high`.

## [3.25.3] - 2026-06-24

Patch release: ships the **finding-sanitizer hardening** merged in #438 to prod. Bundles **`@blackveil/dns-checks` 1.3.18**. `SCORING_MODEL_VERSION` unchanged, scores unchanged (string-channel sanitization only), tool count unchanged (79).

### Changed

- **LLM-facing output sanitizer hardened against terminal-escape, C1, and Unicode-spoofing vectors (OWASP LLM01).** The shared `sanitizeStructuredString` now (1) NFKC-normalizes fullwidth/confusable forms to canonical ASCII, (2) strips full ANSI/CSI escape sequences — including 8-bit C1 CSI (`\x9B`) — before generic control-byte removal (no more `[31m` remnants), (3) strips C0+C1+DEL (`\x00-\x1F`, `\x7F-\x9F`), and (4) removes bidi / zero-width formatting controls that can visually reorder or hide attacker text. The `createFinding` detail channel, `createFinding` metadata chokepoint, and Worker-side `sanitizeDnsData` now share this one path so they cannot drift. Bundles `@blackveil/dns-checks` 1.3.18 (+ `PARITY_CORPUS_VERSION` 1.3.18). Merged in #438.

Patch release: one **server-only** `check_http_security` / `scan_domain` attribution fix. No `@blackveil/dns-checks` core change, `SCORING_MODEL_VERSION` unchanged, tool count unchanged (79). Security-header analysis and scores are unaffected — this only refines CDN attribution.

### Fixed

- **CDN attribution now distinguishes the origin's CDN from a redirect-hop (edge) CDN.** When an apex 301-redirects to its real origin through a different CDN (e.g. `stuff.co.nz`: a CloudFront-fronted apex redirector → a Fastly-served `www` origin), the redirector's CDN signal was accumulated across hops and — because it was checked before the origin's signal — shadowed the origin, so the finding (and the scan-level `cdnProvider`) named the redirector (`CloudFront`) rather than where the site is actually served (`Fastly`). The check still follows the redirect and analyzes the origin's headers (unchanged); intermediate-hop CDN signals are now kept separate from the final origin response. The annotation names the **origin** CDN as primary (`metadata.cdnProvider`) and surfaces any distinct **edge** CDN separately (`metadata.edgeCdnProvider`); an edge-only CDN (origin exposes no CDN signal) is flagged with `metadata.cdnRole: "edge"`. Server-only (`src/tools/check-http-security.ts`).

## [3.25.1] - 2026-06-24

Patch release: three **server-only** `scan_domain` output fixes (maturity label, DKIM aggregate parity with `check_dkim`, and DNSSEC `dnssecSource` mislabel). No `@blackveil/dns-checks` core change, `SCORING_MODEL_VERSION` unchanged, tool count unchanged (79).

### Fixed

- **`scan_domain` maturity no longer labels a spoofable domain "Hardened".** The web-only maturity ladder's Stage 2 label `"Hardened"` both overstated a mid-tier rung and **collided** with the mail ladder's Stage 4 `"Hardened"`, so a fully-spoofable web-only domain (no SPF/`-all`, no DMARC `reject`) displayed the same word as a fully-protected mail domain (e.g. a `57/D+` domain read "Hardened"). Stage 2 is renamed **`"Transport-Hardened"`**, and the top web-only tiers (`Defensive`/`Comprehensive`) now **require an anti-spoof email policy** — infrastructure hardening (TLS/DNSSEC/HSTS/CAA) alone no longer lifts a spoofable domain above Stage 2. Server-only (`src/tools/scan/maturity-staging.ts`); no scoring-model or `@blackveil/dns-checks` change.
- **`scan_domain` DKIM category score now matches the dedicated `check_dkim`.** When a known DKIM-signing provider (e.g. Microsoft 365) is detected via MX, `applyProviderDkimContext` softened the "no DKIM found" finding from high→medium for triage — which silently inflated the category score from the probe-miss floor (50) to 85, even though no DKIM was actually discovered (`controlPresent: false`). The floor is now re-applied, so the aggregate score equals what `check_dkim` returns (50). Server-only (`src/tools/check-dkim.ts`).
- **`dnssecSource` no longer mislabels an unsigned zone as `"domain_configured"`.** An unsigned zone scores 60 (penaltyOverride −40) and therefore `passed === true`, so the `passed`-only fallback in the structured-result builder wrongly stamped unsigned domains `domain_configured`. The fallback now excludes the DNSSEC deficiency findings (`DNSSEC not enabled` / `chain of trust incomplete` / `validation failing`). Server-only (`src/tools/scan/format-report.ts`). The DNSSEC score (60) and CAA score (85 when absent) are unchanged — those are intended, NIST/RFC-justified scoring with `controlPresent: false` set.

## [3.25.0] - 2026-06-23

Minor release: adds the **79th tool `get_domain_rank`** (domain cohort-percentile via the bv-web C1 benchmark endpoint), pickability-tuned tool descriptions, a `priorTool` analytics dimension, a frozen brand-audit-watch webhook contract, and a hot-path latency/concurrency guard. No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged; **tool count 78 → 79**.

### Added

- **`get_domain_rank` tool (count 78 → 79).** Returns a domain's security-posture percentile within a country/sector cohort by calling the bv-web internal C1 benchmark endpoint (`POST /api/internal/mcp/benchmark`) over the `BV_WEB` service binding with `Bearer BV_WEB_INTERNAL_KEY`. Degrade-when-unbound: absent binding / non-2xx / timeout / parse-error all fall back to a labelled `representative` result (never throws). Excluded from the 13-tool agent read-only allowlist. (#436, #434)
- **Tool-pick eval harness + baseline.** A deterministic, offline TF-IDF tool-selection eval (`test/tool-pick-eval.spec.ts`) measuring first-choice pickability, gated at ≥90% (currently 97.6%). No live-model calls, runs in CI. (#432, #429)
- **`priorTool` dimension on the `tool_call` analytics event.** The `tool_call` Analytics Engine event now carries the previous tool name (per-session, append-only blob) for tool-sequence analysis. No PII; canonical tool names only. (#433)
- **Hot-path latency budget + concurrency guard.** A documented latency budget (`src/lib/latency-budget.ts`) plus a non-flaky guard test (interval-overlap, not wall-clock) asserting the `scan_domain` DoH fan-out genuinely parallelizes. Test/observability only — no behavior change. (#437)

### Changed

- **Pickability-tuned tool descriptions.** Tool descriptions rewritten for ≥90% LLM first-choice accuracy (descriptive "Use when…" routing, no prescriptive/injection-style steering). Descriptions only — no tool name/schema drift beyond the new tool. Registry/directory metadata (`server.json`, `smithery.yaml`, README) synced to 79 tools. (#432, #436)
- **Brand-audit-watch webhook payload frozen (C3).** The watch webhook payload shape is now version-pinned (`schemaVersion: 1`) and locked by a producer+consumer contract test; SSRF-guarded at both register and delivery time. (#435)

## [3.24.0] - 2026-06-22

Minor release: adds an additive `inconclusiveCategories` field to the structured scan result, separating a _measurement failure_ (a check that timed-out or errored) from a _deliberate N/A_ (a control that genuinely doesn't apply). No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged; tool count unchanged (78).

### Added

- **`inconclusiveCategories` in `StructuredScanResult` (additive, non-breaking).** `notApplicableCategories` previously conflated two reasons a category is reported with a `null` score: a deliberate skip (e.g. DKIM on a no-MX domain) and a measurement failure (a check whose `checkStatus` is `timeout`/`error` — e.g. `check_http_security` against an AWS WAF endpoint that doesn't serve normal HTTP). The new field surfaces the latter as a guaranteed **subset** of `notApplicableCategories` (always `null` in `categoryScores`), so a consumer can distinguish "could not measure / retry later" from "does not apply". Errored categories still dual-list in `notApplicableCategories`, so existing consumers see the identical shape — the field is opt-in.

## [3.23.0] - 2026-06-20

Minor release: ships the three architectural scalability items that 3.22.0 deliberately held back as proposals (QuotaCoordinator sharding, global-cost-ceiling KV fallback, ProfileAccumulator sharding), each landed behind a default-OFF flag after a Linus-correctness + Adam-security adversarial review. **These deploy dark — every flag defaults to today's exact behavior, so prod is byte-for-byte unchanged until an operator explicitly flips a flag** (which requires its own load-test / reset-window prerequisites). No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged; tool count unchanged (78).

### Added

- **QuotaCoordinator request-sharding (flag-gated, default OFF).** `QUOTA_SHARDING_ENABLED=true` + `QUOTA_SHARD_SALT` spreads per-IP/per-tool quota accounting across sharded Durable Object instances instead of the single `global-quota-coordinator`, relieving the single-DO hot-partition ceiling under global load. Unset (or anything but the exact string `'true'`) → `SINGLETON_ROUTING`, i.e. every quota check stays on the one instance — byte-for-byte today's behavior. Hardened in review: salted routing, malformed-response guard, and per-request batching of the quota checks. The global daily cap stays globally enforced.
- **ProfileAccumulator profile-sharding (flag-gated, default `global`).** `PROFILE_ACCUMULATOR_SHARDING=profile` shards the adaptive-weights EMA accumulator DO per scoring profile so a high-volume profile no longer contends a single instance; any other value (incl. unset) → `'global'`, the current single-accumulator path. Ships with an observable-by-default warm-up guard: when a freshly-split shard reads below `MIN_BENCHMARK_SCANS`, adaptive uplift falls back toward static weights and a `shard_below_benchmark_floor` `degradation` analytics event is emitted rather than degrading silently. Dormant until the flag flips.

### Fixed

- **Global cost ceiling stays globally enforced when the QuotaCoordinator DO breaker opens (always-on).** Previously, when the DO circuit breaker tripped, the global daily cost-ceiling check fell open (per-isolate only), letting aggregate spend exceed the ceiling during a DO outage. The fallback now enforces the ceiling against a KV-backed global counter, emitting `quota_coordinator_fallback` / `cost_ceiling_degraded` `degradation` events so the degraded mode is alertable. This is a behavior bugfix, not flag-gated.

## [3.22.0] - 2026-06-20

Minor release: the second hardening & global-scalability wave (the verified-and-safe follow-ups to 3.21.0). Additive observability + resilience + a behavior-preserving scoring refactor. No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged; tool count unchanged (78). The architectural items (QuotaCoordinator sharding, global-cost-ceiling KV fallback, ProfileAccumulator sharding) are deliberately NOT in this release — they change quota/scoring semantics under concurrency and are tracked as proposals pending a design decision.

### Added

- **Binding-degradation analytics is now LIVE.** 3.21.0 added the warn log + sink hook; this wires the `onBindingDegradation` sink through `ToolRuntimeOptions` to a live analytics client (constructed once at the dispatch boundary from `options.analytics`), so the `degradation` event (`binding_unavailable` / `binding_5xx` / `binding_timeout`, component `recon`/`tls_probe`) is actually emitted and the 15-min cron alert is now active. Sink types unified in `src/lib/binding-degradation.ts`.
- **Edge-colo telemetry dimension.** `request.cf.colo` is captured at the request entry points and appended as a new trailing blob on the `mcp_request` and `tool_call` Analytics Engine events (append-only — existing position-indexed queries unaffected) and stamped into `LogEvent`; per-colo p95/error-rate query variants added so a single-datacenter regression no longer averages out of the global alert thresholds.
- **Async-path observability.** Cron/queue/DO batch outcomes now emit a queryable `queue_batch` Analytics Engine event (handler/outcome/duration/failure-count) with a cron alert, closing the gap where brand-audit queue/cron failures were structurally outside `queryRecentAnomalies`.
- **Tail-consumer Worker.** A self-referential `tail()` handler (`src/tail.ts`, wired via `tail_consumers` in `wrangler.jsonc`) aggregates invocation traces by colo+outcome+scriptName into `MCP_ANALYTICS`, durably capturing exceptions that never reach the in-band emit path.
- **scan_domain outbound-concurrency semaphore.** The ~19-way DoH fan-out is now bounded by a per-scan `Semaphore` (sized by `SCAN_DNS_CONCURRENCY`, env-overridable, clamped [1,50]) to smooth tail-latency and Workers subrequest pressure; scan results/scores are unchanged.

### Changed

- **scan_domain subrequest abort-on-timeout.** Per-check and scan-level timeouts now abort in-flight DoH/HTTPS subrequests (a scan-level `AbortController` plus a per-check controller linked via `AbortSignal.any`, threaded into `queryDns` and the raw-`fetch` ssl/http checks) instead of merely abandoning them — reclaiming subrequest budget (chiefly a BSL Free-plan safety + tail-latency win). A timed-out check cancels only its own fetches, never a sibling's still-needed work.

### Performance

- **scan_domain score + domain-context recompute dedup** — reuse the score+context computed once instead of recomputing it 4× on the hot path; memoize `detectDomainContext`. Behavior-preserving (the scoring snapshot suites are unchanged).

## [3.21.0] - 2026-06-20

Minor release: hardening & global-scalability ship-now wave from a multi-agent audit of the server. Additive observability + security defense-in-depth + a dependency patch bump. No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged; tool count unchanged (78).

### Added

- **Server-generated request correlation ID.** Each inbound request is stamped with a `correlationId` (prefers `cf-ray` for cross-correlation with Cloudflare logs, else `crypto.randomUUID()`), threaded via `ExecuteMcpRequestOptions` and stamped onto every `logEvent` on the path — kept distinct from the client-chosen JSON-RPC `requestId` so multi-line traces (auth/rate-limit/dispatch/catch) can be stitched.
- **Owner-gated deep `/health` readiness mode.** `GET /health?deep=1` (owner-gated; non-owner → 403) runs bounded round-trip probes against `SCAN_CACHE` (KV get/put/delete) and `QUOTA_COORDINATOR` (DO reachability), returning per-binding status. The default cheap liveness path is unchanged.
- **Binding-degradation telemetry for the operator-only fail-soft bindings** (`BV_RECON`, `BV_TLS_PROBE`). Present-but-failing branches (5xx / timeout / network-unavailable) now emit a structured `binding_degradation` warn log and an optional, fail-soft `degradation` analytics sink (members `binding_unavailable` / `binding_5xx` / `binding_timeout`); expected-absence (BSL self-host) and the recon-404 branch stay silent. Adds a `queryBindingDegradation` query + a 15-min cron alert (`ALERT_BINDING_DEGRADATION_THRESHOLD`). NOTE: the analytics sink is not yet threaded to a live client, so runtime emission is currently the warn log; the analytics-event path + its cron alert activate when a follow-up wires the sink.

### Changed

- **Dependency patch bump:** `hono` 4.12.25 → 4.12.26, `wrangler` → 4.103.0, `@cloudflare/vitest-pool-workers` → 0.16.18, `@cloudflare/workers-types` → 4.20260620.1 (the three Cloudflare devDeps moved in lockstep). 0 npm-audit vulnerabilities.

### Security

- **`PROVIDER_SIGNATURES_URL` fetch routed through `validateOutboundUrl`/`safeFetch`** so an operator-configured signature-source URL gets the same Cloudflare-internal-hostname + userinfo SSRF rejection as the BIMI/RDAP paths (defense-in-depth; operator-set, not request-attacker-controlled).
- **Removed the unreachable length-mismatch branch in `matchesStaticDevKey`'s constant-time compare** (both operands are invariantly 32-byte SHA-256 digests); the compare now iterates the full fixed 32 bytes, matching the canonical helper. No functional change.

## [3.20.0] - 2026-06-20

Minor release: async `discover_brand_domains` (start → poll → fetch) to fix interactive-client timeouts, plus two brand-discovery correctness fixes. Tool count 75 → **78**. No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged.

### Added

- **Async brand-domain discovery** — `discover_brand_domains_start` / `discover_brand_domains_status` / `discover_brand_domains_findings`. The synchronous `discover_brand_domains` runs ~24s to its fan-out budget and times out interactive MCP clients (e.g. Claude Desktop) even though the Worker completes successfully. The new start→poll→fetch trio offloads the slow sweep onto the existing brand-audit Cloudflare Queue + D1 store (a new `discover_only` queue phase running to the consumer's 300s budget), returning an `operationId` immediately. `discover_brand_domains_start` is mutating + paid-gated (developer+); the pollers are read-only and free. The synchronous tool is retained (it remains the fallback for BSL self-hosts without the queue/D1 bindings).

### Fixed

- **SAN signal authentication** (`src/tenants/discovery/san-correlator.ts` + threading). The brand-discovery SAN correlator's `bv-certstream-worker` `/sans` call sent no `Authorization` header, so it 401'd and silently fell back to rate-limited direct crt.sh — producing `san: error` (and starving the `san_recursive` signal) for large brand portfolios. The certstream Bearer token is now threaded through the discover, pipeline, and queue-consumer paths, mirroring `discover_subdomains`.
- **Literal-seed scanning** (`src/schemas/tool-definitions.ts`, `src/schemas/tool-args.ts`). The brand-centric `discover_brand_domains` description led models to substitute a "canonical" brand domain for the literal seed (e.g. scanning `anthropic.com` when asked for `clau.de`). The description and `domain` param now instruct scanning the exact seed verbatim, with related labels directed to `brand_aliases`.

## [3.19.1] - 2026-06-19

Patch release: P3 defense-in-depth hardening from the 3.19.0 full-server audit (the deferred follow-up items). No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged; tool count unchanged (75).

### Security / hardening

- **`scan_buckets_findings` output cap** (`src/tools/scan-buckets.ts`). The in-scope findings array spread into the MCP `structuredContent` channel is now capped (`BUCKET_FINDINGS_MAX = 200`) with coherent truncation markers, mirroring the OSINT projection — bounds response/token size on a large upstream payload.
- **`scan_buckets` target tokenization** now derives the org token from the `tldts`-backed public-suffix helper (`src/lib/public-suffix.ts`) instead of a hand-rolled suffix list. Fixes multi-label-subdomain over-keep, drops the public suffix from the compact match token, and retires the partial hardcoded PSL set. The filter remains fail-open (in-scope buckets are never wrongly dropped). Adds a defensive `scanId` character guard before KV-key construction.
- **`probeRdap` SSRF parity** (`src/tools/check-lookalikes.ts`). The lookalikes RDAP probe now routes through `safeFetch` (matching `check-rdap-lookup`'s `fetchRdapResponse`) so the SSRF allow/deny gate applies even if the RDAP server map ever gains a non-static entry. Behavior-preserving for the legitimate path.

### Changed

- Added backward-compat regression tests for the `OAUTH_ISSUER`-unset JWT path (`test/oauth/bearer-jwt.spec.ts`). The verify path is intentionally unchanged — sign/verify derive the issuer symmetrically and a configured-issuer mismatch is already rejected.

## [3.19.0] - 2026-06-19

Feature + security-hardening release from a full-server best-practices audit. No scoring/scan-model change; `SCORING_MODEL_VERSION` unchanged; tool count unchanged (75).

### Added

- **`scan_buckets_findings` target/provider scoping** (`src/tools/scan-buckets.ts`). The tool now accepts optional `target` (domain) and `providers[]` arguments to filter upstream cloud-bucket discovery results down to in-scope buckets only. Scope is persisted in KV at `scan_buckets_start`, so a `scanId`-only poll reuses it. This reduces out-of-scope data echoed to clients (data minimization). Operator-deploy only (bv-recon binding); fail-open in the safe direction (rows are kept when scope can't be determined, never wrongly dropped); the `scan_buckets_findings` cache key now includes the scope.

### Security

- **F7 (OWASP LLM01) metadata-sanitization parity.** The root `@blackveil/dns-checks` `createFinding` (`packages/dns-checks/src/check-utils.ts`) now sanitizes finding `metadata` at the chokepoint, matching the `/scoring` export patched in #416. Closes a latent bypass where a core check placing a raw record string into metadata would skip sanitization. Completes the work deferred from 3.17.2 (#389). Pinned by `test/audits/createfinding-metadata-parity.audit.test.ts`.
- **Bounded best-effort fetches.** Added `AbortSignal.timeout(5s)` to the scan-telemetry stream POST (`src/lib/hooks/analytics-stream.ts`) and the fuzzing-alert webhook (`src/scheduled.ts`), so a stalled bv-web ingest route or operator webhook can't keep a `waitUntil()` promise (or the 15-min cron tick) alive to the wall-clock limit — parity with the timeout-bounded calls in `lib/alerting.ts` / `lib/analytics-engine.ts`.

### Changed

- Test fixtures in `test/scan-buckets.spec.ts` use reserved placeholder domains.

## [3.18.1] - 2026-06-18

Maintenance release: dependency bumps only. No scoring/scan change; `SCORING_MODEL_VERSION` unchanged; tool count unchanged (75).

### Changed

- **Dependencies:** bump `tldts` 7.4.2 → 7.4.3 (runtime — public-suffix data refresh used by `src/lib/public-suffix.ts`). Dev tooling: Cloudflare group (`wrangler` 4.99 → 4.101, `miniflare`/`workerd` to `20260616`), `vitest` 4.1.8 → 4.1.9, `eslint` 10.4.1 → 10.5.0, `typescript-eslint` 8.61.0 → 8.61.1, `playwright` 1.60.0 → 1.61.0 (#406–#411).

## [3.18.0] - 2026-06-11

### Security

- **Internal:** add `agent-chat` caller principal (`X-BV-Caller: agent-chat`) with a server-side 13-tool read-only allowlist on `/internal/tools/{call,batch}`. Defense-in-depth for the bv-web agent feature — non-allowlisted tools (mutating/offensive/identity) are rejected with `403 { "error": "agent_tool_not_allowed" }` even if the consuming gateway is bypassed. Alias-normalized before the check; audit-pinned (`agent-tool-allowlist.audit.test.ts`).

## [3.17.2] - 2026-06-10

Patch release: fixes a P0 regression introduced in 3.17.1 plus follow-up hardening found in a post-merge code review of #387. No scoring/scan change; `SCORING_MODEL_VERSION` stays `1.2.0`; tool count unchanged (75).

### Fixed

- **(P0) `identity_secops` M365 tools were broken for authenticated callers** (`src/mcp/execute.ts`). 3.17.1's Layer-2 guard (`m365Proxy && !keyHash`) fired for every authenticated public caller because `executeMcpRequest` never forwarded `keyHash` into the `dispatchMcpMethod` runtime options — so `query_signins`/`query_ual`/`get_ca_policies`/`assess_coverage` returned `m365_proxy_unauthenticated`. Now `keyHash` is threaded into both dispatch paths (which also finally delivers the real principal to bv-web's M365 proxy — the original P1's intent). Covered by a new integration test through `executeMcpRequest`. Side effect: mutating-tool request-dedup now correctly engages for authenticated public callers (was silently skipped).
- **(perf) Tenant resolver no longer issues a full-row registry query on every cache hit** (`src/tenants/tenant-resolver.ts`). The active-flag recheck now uses a cheap single-column probe (`SELECT active …`), restoring the cache benefit on the per-message queue-consumer hot path.
- **(availability) Tenant resolver cache hit serves the cached tenant on a transient registry-read error** instead of dropping the entry and failing — a momentary D1 blip no longer breaks active tenants. Prompt-deactivation behavior is preserved (definitive `active=false`/missing still evicts).
- **(input validation) `/discover` now validates DB-read seed domains** (`watch=1` rows) through `validateDomain`/`sanitizeDomain`, matching the caller-seed and auto-import paths.

### Changed / hardening

- **`AUTH_REQUIRED_TOOLS` is now CI-pinned to the `identity_secops` tool group** (`test/identity-secops-auth-gate.spec.ts` derives the expected set from `TOOL_DEFS`), so a new M365 tool cannot ship unauthenticated without failing CI.
- **`TENANT_KEY_SCOPE` matching tolerates both the full 64-hex `SHA-256(bearer)` and its 16-char prefix** (`src/tenants/routes.ts`), removing a silent fail-open when an operator copies the truncated `keyHash`; key format documented.
- **Tenant-scope check factored into one `denyIfOutOfScope` helper** called at all four tenant routes, with a coverage audit asserting every tenant-resolving route also scope-checks.
- **De-duplicated sanitizers**: `osint-investigate` now imports the shared `src/lib/sanitize-upstream.ts` (was a byte-identical copy); deleted the dead `src/tools/dkim-analysis.ts` duplicate (the package copy is canonical). _(Deferred: generalizing `createFinding` to sanitize all finding `metadata` at the chokepoint — larger change spanning the vendored `dns-checks` package; tracked in #389.)_

## [3.17.1] - 2026-06-10

Patch release: security-audit remediation. A full-project security audit (OWASP Top 10 / LLM Top 10 / Agentic ASI Top 10) surfaced 2 High, 3 Medium, and 6 Low/Info findings (0 Critical); this ships TDD'd fixes for all actionable findings plus defense-in-depth hardening. No scoring or scan change; `SCORING_MODEL_VERSION` stays `1.2.0`; tool count unchanged (75).

### Security

- **(P1) `identity_secops` tools now require authentication** (`src/mcp/execute.ts`, `src/lib/config.ts`, `src/handlers/tools.ts`). `query_signins` / `query_ual` / `get_ca_policies` / `assess_coverage` were reachable by an unauthenticated public `/mcp` caller and forwarded to bv-web's internal M365 proxy carrying the trusted internal bearer with `keyHash: undefined`. Now: an unauthenticated call is rejected pre-dispatch (HTTP 401, new `AUTH_REQUIRED_TOOLS` SSOT), and the registry path hard-rejects when no real principal (`keyHash`) is present (defense-in-depth).
- **(P1) Indirect prompt-injection hardening for recon tools** (`src/tools/scan-buckets.ts`, `src/tools/check-realtime-threat-feed.ts`, new `src/lib/sanitize-upstream.ts`). Raw upstream bv-recon JSON was spread into finding `metadata` (which `createFinding` does not sanitize) and reached the LLM via `structuredContent`. Upstream values are now sanitized + size-bounded (matching the existing OSINT F7 mitigation).
- **(P2) SSRF: `check_lookalikes` web-content probe** (`src/tools/check-lookalikes.ts`) switched from raw `fetch(redirect:'follow')` on an attacker-influenced host to `safeFetch` with `redirect:'manual'` (closes a blind reachability oracle for Cloudflare-internal hosts).
- **(P2) Output injection: generated DMARC record** (`src/schemas/tool-args.ts`, `src/tools/generate-records.ts`). `rua_email` is now validated against a mailto-safe pattern (rejects `;`, whitespace, `,`, control chars) at the schema layer + re-validated at interpolation, preventing DMARC tag injection into a copy-paste-ready record.
- **(P2/P3) Tenant isolation hardening** (`src/tenants/routes.ts`, `src/tenants/tenant-resolver.ts`). Opt-in, backward-compatible per-credential tenant-scope assertion (`X-Tenant-Scope` / `TENANT_KEY_SCOPE`; intersected, never widened by the caller-supplied header); tenant-resolver re-validates the registry `active` flag on cache hits (prompt deactivation); `/discover` seed + auto-import domains now run through `validateDomain`/`sanitizeDomain`. The single-key prod flow is unchanged.
- **(P3) OAuth token TTL clamp** (`src/oauth/token.ts`). JWT TTL is clamped to `entitlementExpiresAt` when present (and `invalid_grant` when already lapsed), so a token cannot outlive its paid entitlement up to the 90-day default.
- **(Info) ReDoS false-positives suppressed** (`packages/dns-checks/src/checks/dkim-analysis.ts`, `src/tools/dkim-analysis.ts`) with `nosemgrep` + a literal-tag guard; doc tool-count corrected (80 → 75).

## [3.17.0] - 2026-06-09

Minor release: consolidates the six `generate_*` remediation tools into a single artifact-discriminated `generate` tool, trimming the agent-facing tool surface **80 → 75** (#384). Backward-compatible — the deprecated names still resolve via dispatch-layer aliases. No scoring or scan change (`generate` is not `scanIncluded`); `SCORING_MODEL_VERSION` stays `1.2.0`.

### Changed

- **`generate_fix_plan` / `generate_spf_record` / `generate_dmarc_record` / `generate_dkim_config` / `generate_mta_sts_policy` / `generate_rollout_plan` merged into `generate`** (`src/schemas/tool-args.ts`, `src/handlers/tools.ts`). The `artifact` parameter selects the output (`fix_plan`, `spf_record`, `dmarc_record`, `dkim_config`, `mta_sts_policy`, `rollout_plan`); per-artifact validation constraints are preserved. Reduces the per-session tool-schema context load and tool-selection ambiguity for MCP clients.

### Added

- **Arg-injecting tool aliases** (`resolveToolAlias` in `src/handlers/tool-args.ts`). Deprecated tool names resolve to their merged tool and inject the discriminator at the dispatch boundary, so `generate_spf_record({domain})` → `generate({domain, artifact:'spf_record'})`. Injected args are forced over caller args. `normalizeToolName` stays name-only for routing/quota/analytics; old names count against `generate`'s quota.

## [3.16.1] - 2026-06-08

Patch release: 17 fixes from a multi-dimension MCP / Cloudflare / DevSecOps best-practice audit (12 findings) plus its self-review (5 follow-ups), each gated behind a failing-before / passing-after test (#381). No tools added or removed (still 80); `SCORING_MODEL_VERSION` stays `1.2.0`. No scoring change. Three new audit tripwires guard against recurrence.

### Fixed

- **JSON-RPC `id: null` is now treated as a real request, not a notification**, on both the HTTP (`src/mcp/execute.ts`) and stdio (`src/stdio.ts`) transports — a spec-conformant client sending `id: null` previously got a 202 and hung. Notification detection is consolidated into one crash-safe `isJsonRpcNotification()` helper (`src/lib/json-rpc.ts`) that guards against an absent/non-string `method` (a malformed stdin message no longer throws and, in a batch, no longer wipes the other entries' responses).
- **OSINT recon text entering `structuredContent` is now sanitized recursively** (`src/tools/osint-investigate.ts`). `capString` previously sanitized only top-level strings, so injection payloads nested inside object/array finding fields (`details`, `aiAnalysis`, `progress`, `options`) reached the calling LLM raw — an indirect prompt-injection sink (operator-deploy `BV_RECON` only). Now every nested string is sanitized (depth-capped).
- **Bootstrap-derived RDAP fetch now routes through `safeFetch`** (`src/tools/check-rdap-lookup.ts`), so the IANA-bootstrap-sourced RDAP server host is re-validated by the SSRF gate per the repo convention.
- **Weekly tenant rescan cron now fires** (`src/index.ts`). The scheduled dispatcher matched `'0 2 * * 0'` but the deployed trigger ships as the named form `'0 2 * * SUN'`; cron strings are now normalized before comparison so the match is day-of-week-form-independent.
- **Half-wired `degradation` analytics removed** (`src/lib/analytics.ts`, `src/tools/scan-domain.ts`): never-emitted scan-level members, a dead `_scanId`, an unused dedup window and FNV collision probe. The live `kv_fallback` event is unchanged.
- **Dead `hasPublicClientIpHeader` helper removed** (`src/lib/client-ip.ts`) — its docstring falsely claimed it gated `/internal/*`; the real guard is `isPublicInternetRequest`.

### Changed

- **`deploy:prod` now rebuilds `@blackveil/dns-checks` before deploying** (`package.json`), and `scripts/inject-private-config.cjs` **fails closed** (`process.exit(1)`) when the private overlay is missing — closing two latent stale-/misconfigured-prod-deploy foot-guns.
- **`publish.yml` permissions scoped per-job** (workflow default `contents: read`; `id-token: write` only on npm-publish, `contents: write` only on version-bump and github-release), and **all GitHub Actions SHA-pinned** across active workflows.
- **MCP annotation/schema honesty**: `delete_brand_audit_watch` now reports `idempotentHint: true` (delete-by-id is idempotent); the five `.strict()` osint/bucket tool schemas now publish `additionalProperties: false` to match their runtime validation.

### Tests

- New audit tripwires: `cron-dispatch-coverage` (every `wrangler` cron has a dispatcher branch), `deploy-pipeline` (deploy:prod rebuilds dns-checks; inject script fails closed), `workflow-permissions` (least-privilege OIDC + SHA-pinning).

## [3.16.0] - 2026-06-07

Minor release: adds one standalone intelligence tool (**79 → 80**), `SCORING_MODEL_VERSION` unchanged (`1.2.0` — not a scored category).

### Added

- **`check_agent_discovery`** — assesses the security posture of IETF BANDAID agent-discovery records (`draft-mozleywilliams-dnsop-dnsaid`), complementary to the [dns-aid](https://github.com/dns-aid/dns-aid-core) reference implementation. Detects SVCB agent records under `_agents` / `_index._{protocol}._agents`, reports whether the discovery zone is **DNSSEC-anchored** (unsigned = spoofable agent endpoints; reads the AD flag from the response that carried the records), and verifies **capability-document integrity** (`cap` / `cap-sha256`, base64url per dns-aid's `cap_fetcher`, fetched via `safeFetch` under the SSRF gate). Standalone/intelligence tool: out-of-union category, `group: 'intelligence'`, not scored, not part of `scan_domain`. Uses RFC 9460 Private-Use SVCB param code points (65400–65409) pending IANA assignment.
- `SVCB` (type 64) added to the DoH `RecordType` map.

## [3.15.1] - 2026-06-06

Patch release: six bug fixes from an adversarial bug-hunt sweep, each gated behind a failing-before / passing-after test (#376). No tools added or removed (still 79); `SCORING_MODEL_VERSION` stays `1.2.0`. One scoring change is RFC-correctness (first item) with narrow, documented impact.

### Fixed

- **SPF `redirect=` now counts toward the RFC 7208 §4.6.4 10-lookup budget** (`packages/dns-checks` `analyzeSpfLookupBudget`). It was excluded (citing §6.1's modifier classification), undercounting by one per redirect. The recursive count is unchanged, so there is no double-count. Impact is narrow: only a record with exactly 8 lookup mechanisms plus a `redirect=` newly crosses the `>=9` near-limit threshold. Cross-consistent with `resolve_spf_chain`.
- **`check_subdomain_takeover` cache key now hashes the caller-supplied subdomain list contents, not just its length** (`src/handlers/tools.ts`). Two different same-length lists previously collided on one 5-minute cache entry, so a caller could receive another caller's results.
- **Transient check errors during `scan_domain` are no longer cached** (`src/tools/scan-domain.ts`). `safeCheck` now marks the error/timeout result `partial: true` and `runCachedCheck` skips caching partial results, so a one-off DNS/timeout failure self-heals instead of being served to direct `check_*` calls for five minutes.
- **OAuth JWT auth now returns a `keyHash`** (`src/lib/tier-auth.ts`), so per-key daily quota and concurrency limits key on the credential instead of falling back to client IP for developer/enterprise callers.
- **Request-dedup keys on `keyHash` only** (`src/handlers/tools.ts`). It previously used `principalId` (= `keyHash ?? ipHash`), so an unauthenticated caller's `ipHash` became a truthy principal and defeated the documented skip — two callers behind one NAT could share a dedup fingerprint and replay each other's operation IDs.
- **The `unknown_tool` fuzzing signal is now recorded on the JSON transport** (`src/mcp/execute.ts`), not only the SSE path, so unknown-tool probing over `Accept: application/json` increments the abuse counter.

## [3.15.0] - 2026-06-04

MCP token-hygiene follow-up to the #363 best-practices work. Worker `src/`-only; the `@blackveil/dns-checks` core and the scoring model (`SCORING_MODEL_VERSION` stays `1.2.0`) are untouched. No tool was added or removed (still 79).

### Changed

- **Drop the redundant `STRUCTURED_RESULT` comment for `structuredContent`-capable clients.** In `full` format the scan payload was delivered twice — the embedded `<!-- STRUCTURED_RESULT … -->` comment **and** the MCP-standard `structuredContent` field (verified byte-identical), ~1.5 KB / ~400 tokens per `scan_domain`. `stripRedundantStructuredComment()` (`src/mcp/dispatch.ts`) now removes the comment at the `tools/call` dispatch boundary when the client can read `structuredContent`. Conservatively gated: strips only when `structuredContent` is present, the client is **not** a known comment-parser (`STRUCTURED_COMMENT_LEGACY_CLIENTS` = `{blackveil_dns_action}`), **and** it either negotiated protocol `>= 2025-06-18` (per the `MCP-Protocol-Version` request header) **or** is a verified positive-drop client (`STRUCTURED_COMMENT_DROP_CLIENTS` = `{bv_claude_dns_proxy}`, which forwards prose to Claude Desktop and parses neither channel). Emission stays format-driven in `buildToolContent`; the need-it decision lives at dispatch where the client/protocol signals are. (#369)

## [3.14.0] - 2026-06-04

MCP best-practices follow-up from the protocol audit (issue #363). Four additive, non-score-affecting improvements to the MCP surface — Worker `src/`-only, the `@blackveil/dns-checks` core and the scoring model (`SCORING_MODEL_VERSION` stays `1.2.0`) are untouched. No tool was added or removed (still 79).

### Added

- **`_meta.recommended` starter-set flag on `tools/list`.** A curated subset (`scan_domain`, `explain_finding`, `compare_baseline`) is flagged `_meta.recommended: true` and named in the `initialize` `instructions` string, giving clients a default entry point into the 79-tool surface without a breaking contract change. Naive clients are unaffected; filtering clients gain a starter set. (#365)
- **Automatic request-dedup window for mutating tools.** The 8 mutating `*_start` / `register_*` tools force a cache-miss by design, so a client network-retry of identical args created a duplicate watch/scan/investigation. A short-lived (90s) KV window now fingerprints `(principal · tool · canonical args)` and replays the prior **successful** result on a duplicate, so the retry gets the same operation ID. Store-on-success only; skipped without an authenticated principal; fail-soft; best-effort (not a lock). (#366)
- **`MCP-Protocol-Version` request-header observation.** The header (sent by clients on post-`initialize` requests per MCP 2025-06-18) is now read on `/mcp` POST requests and an unsupported value is logged for spec-awareness. It is **observed, never rejected** — most clients omit or lag the header, so a hard `400` would break them; strict rejection is left as a deliberate one-line gate. `initialize` is exempt. (#367)

### Fixed

- **Transient-DNS handling unified for `check_spf` / `check_ptr`.** Both now emit the retried `checkStatus: 'error'` shape via `buildDnsErrorResult` instead of the un-retried heuristic `missingControl` shape, so a transient DNS hiccup during a scan is retried (matching `check_dmarc`/`check_tlsrpt`/`check_bimi`) and excluded from scoring as inconclusive rather than zeroed. Score-equivalent on the headline number; closes a latent no-retry-on-transient gap. `check_http_security` deliberately excluded (its `'timeout'` shape is intentionally not retried — the budget is already spent).

### Verified on production

Confirmed live against the deployed worker (Cloudflare Version `318b6f0c`):

- **#365 — starter-set flag.** `initialize` advertises `serverInfo.version` `3.14.0` and the new starter-set `instructions` string; `tools/list` carries `scan_domain._meta.recommended: true`, with the recommended set exactly `{scan_domain, explain_finding, compare_baseline}`; tool count unchanged at 79.
- **#366 — dedup window.** Two identical `register_brand_audit_watch` calls (same principal, within the window) returned the **same** `watchId`, and the listing showed **exactly one** persisted row — proving the duplicate was fully short-circuited (no second INSERT), not merely a replayed payload. A call with different args returned a distinct `watchId` (negative control). Test watches were cleaned up afterward.
- **#367 — protocol-header observation.** A post-`initialize` request with a supported, absent, unsupported, or garbage `MCP-Protocol-Version` header all returned `200` (never rejected). Log inspection confirmed the observation warn (`category: 'protocol'`) fired **only** for the two unsupported values on a non-`initialize` method, and stayed silent for the supported value and for an unsupported header sent on `initialize` (the documented exemption).

## [3.13.2] - 2026-06-04

Completes the 3.13.1 telemetry fix: the JSON-RPC error code is now recorded on **both** dispatch paths. 3.13.1 wired it only into the SSE/streaming dispatch path (`execute.ts:876`); the JSON/non-streaming dispatch path (`:984`) computed `hasJsonRpcError` but discarded the code, so `double2` stayed `0` for JSON-transport tool/method errors. Found during post-deploy verification — live errors recorded with `code=0`.

### Fixed

- **JSON-RPC error code on the JSON dispatch path.** `execute.ts` now extracts `errPayload?.code` and passes it to `emitRequestAnalytics` on the non-streaming dispatch branch, mirroring the streaming branch. Both transports now populate `double2` with the error code. (Known remaining gap: pre-dispatch early-return rejections — JSON-RPC validation `-32600`, auth, session, rate-limit `-32029` — still emit without a code; those are distinguishable via `status`/`method`/the dedicated `rate_limit` event, and are left for a follow-up.)

## [3.13.1] - 2026-06-04

Observability fix: the `mcp_request` analytics event now records the **JSON-RPC error code** so error spikes are diagnosable from telemetry alone. The code was already computed and passed to the emit boundary (for fuzzing classification) but was dropped before being written — meaning a request-level error storm could only be characterized as "error", never by cause. The scoring model is **unchanged** (`SCORING_MODEL_VERSION` stays `1.2.0`).

### Added

- **JSON-RPC error code on `mcp_request` telemetry (`double2`).** `emitRequestEvent` now writes `abs(jsonRpcErrorCode)` to `double2` (0 when no error). Codes are negative per the JSON-RPC spec and `sanitizeNumber` clamps `<0` to `0`, so the magnitude is stored and queried as a positive integer (e.g. `32602` = invalid params, `32603` = internal error, `32029` = rate limit). Enables per-error-code breakdowns of authenticated error bursts that previously bottomed out at an undetermined cause. `tool_call` keeps `double2 = score`.

Adds **`check_ptr`** — a forward-confirmed reverse DNS (FCrDNS) check for a domain's mail servers — taking the tool surface to **79 MCP tools** and the scored scan surface to **19 categories**. FCrDNS is a mail-deliverability and sender-reputation signal that pure DNS-record scanning did not previously surface.

### Added

- **`check_ptr` (forward-confirmed reverse DNS).** For each MX host, resolves its A records, performs a PTR lookup on each IP, then **forward-confirms** — the PTR hostname's A records must contain the original IP (canonical FCrDNS). Managed mail providers (Google / Microsoft 365) are credited via the existing provider-signatures subsystem rather than flagged, so provider-controlled infrastructure isn't penalized. Scored as a **Hardening-tier (bonus-only)** category mirroring `check_dane`: absence never penalizes (`info`); a present-but-unconfirmed PTR is `low` (a real misconfiguration); a transient DNS failure is excluded from the score as inconclusive. Wired into `scan_domain` (now 19 categories) and gated by the standard per-tool quotas (free 25/day).

### Changed

- **Hardening tier rebalanced 9 → 10 categories.** The hardening bonus is count-based (`tierSplit.hardening / hardeningCount`), so adding `check_ptr` slightly redistributes the 10 % hardening bonus across one more category. The score **floor is unaffected** (hardening never subtracts) and existing per-profile score snapshots are **unchanged** — the dilution rounds to the same integer grades.

## [3.12.0] - 2026-06-03

Cache-control discoverability release: `force_refresh` is now declared in the published `inputSchema` of every **cached** tool, so clients can discover the cache-bypass instead of relying on undocumented passthrough. The flag already functioned at runtime on the `check_*` tools (central `skipCache` + `BaseDomainArgs.passthrough()`); this release makes it visible and fixes the scan-delegating tools that silently ignored it. The scoring model is **unchanged** (`SCORING_MODEL_VERSION` stays `1.2.0`).

### Added

- **`force_refresh` declared on cached tools' `inputSchema`.** Added `force_refresh: z.boolean().optional()` to the 9 Zod schemas backing cached tools — `BaseDomainArgs` (covers ~30 `check_*`/DNS tools in one edit), `CheckDkimArgs`, `CheckFastFluxArgs`, `CheckSubdomainTakeoverArgs`, `CompareDomainsArgs`, `CompareBaselineArgs`, `AnalyzeDriftArgs`, `DiscoverBrandDomainsArgs`, `BrandAuditSingleArgs` (`scan_domain`/`batch_scan` already had it). The flag now appears in those tools' published `inputSchema` so MCP clients can discover and send it. Stateless tools (generators, `explain_finding`, M365/OSINT/recon queries, brand-audit pollers) intentionally **omit** it — there it would be a misleading no-op; a `tool-definitions` contract test enforces the split.

### Fixed

- **Scan-delegating tools now honor `force_refresh`.** `compare_domains`, `compare_baseline`, `generate_fix_plan`, `analyze_drift`, and `map_compliance` call `scanDomain` internally but previously did **not** forward the caller's `force_refresh`, silently serving cached scans. They now thread it through (`analyze_drift`'s stored-baseline read is deliberately untouched — refresh applies only to the fresh comparison scan). **Verified live on prod 3.12.0** (`generate_fix_plan` on cloudflare.com, alternated ×3): cached calls returned in ~0.13 s (per-check cache hits) while `force_refresh:true` consistently took ~2.3 s (full ~18-check re-scan) — a clean ~17–20× separation with no overlap, confirming the flag reaches `scanDomain` and bypasses the per-check cache.

## [3.11.0] - 2026-06-03

Combosquat detection release: the brand-audit and `check_lookalikes` pipelines now catch combosquatting domains (a brand token embedded in a longer label, e.g. `paypal-login.com`) that whole-label edit distance structurally misses — appending a token inflates `maxLen` and collapses normalized similarity below the lookalike threshold. This release also carries the first shipped `ScanScore.tierBreakdown` output field (#355) and advances the `@blackveil/dns-checks` sub-package to 1.3.15. The scoring model is **unchanged** (`SCORING_MODEL_VERSION` stays `1.2.0`): combosquat is detection coverage and `tierBreakdown` is an additive output field — neither alters weights, thresholds, or grade boundaries.

### Added

- **Combosquat detection across classification and generation.** `combosquatMatch()` (token-containment in `domain-similarity.ts`) recognizes a brand token as an exact delimited segment (`brand-login`, `secure-brand`) or an undelimited brand±lure affix, independent of edit distance. A lure-keyword-gated `isCombosquat` rule (Rule 4.7 in `classifyCandidate`) routes lure-bearing combos (`paypal-verify`) to the existing `impersonation` bucket with `impersonation_risk`, while non-lure brand+generic combos (`apple-shop`, `apple-cz`) fall through to `indeterminate` (manual review) — matching the calibrated fixtures and avoiding over-firing on legitimate/defensive registrations. Same-registrant-family and shared-infrastructure (TXT/MX/NS) signals downgrade defensive registrations. `check_lookalikes` additionally **generates** combosquat candidates (`generateCombosquats()`: brand + curated lure affix, hyphen-delimited, both positions, capped at 20) and merges them into the permutation set; `calibrateLookalikeSeverity()` rates them on infrastructure (MX/A/registration age/disposable-MX/web-content), not string similarity, so the existing severity calibration and defensive downgrades apply unchanged.
- **`ScanScore.tierBreakdown` output field (#355).** `computeScanScore` now surfaces the three-tier breakdown (core/protective/hardening) it already computed but previously dropped when mapping to `ScanScore`. Additive output only — no score or finding changes. (First shipped in this release; prod 3.10.0 did not carry it.)

### Changed

- **`@blackveil/dns-checks` → 1.3.15** (`PARITY_CORPUS_VERSION` in lockstep). Sub-package version advances so the next bv-web-vendored tarball is reproducible from a real commit; no fixtures regenerated (the #353/#354 detection fixes move no parity-corpus score).

## [3.10.0] - 2026-06-03

SPF detection-accuracy release: `check_spf` now identifies an SPF record per RFC 7208 §4.5 — the record must _begin_ with the `v=spf1` version token — instead of matching `v=spf1` anywhere in the TXT data. This corrects a class of false negatives where a malformed record caused a genuinely-unprotected domain to be reported as having SPF. The scoring model is **unchanged** (`SCORING_MODEL_VERSION` stays `1.2.0`): this is a check-detection fix, not a scoring-policy change — but because it corrects the SPF category result, per-domain scores move for the (rare) affected domains, in the direction of correctly penalizing the missing control.

### Fixed

- **`check_spf` anchors SPF detection to the start of the record (RFC 7208 §4.5).** Detection used `concatenatedTxt.match(/v=spf1[^]*/i)` over all TXT records joined together, so any record that merely _contained_ `v=spf1` was treated as a valid SPF record. Two real-world malformed shapes slipped through as false negatives: a paste artefact (`"Value: v=spf1 include:… ~all"` — does not begin with `v=spf1`, so receivers ignore it) and run-together mechanisms (`"v=spf1include:…"` — the version token must be followed by a space or end-of-record per the ABNF). Both are now correctly reported as **No SPF record found** (critical), since receivers treat each as having no SPF. Detection now filters per-record with `^v=spf1(\s|$)` (each TXT element is one complete RR — multi-string chunks are pre-joined by the DNS layer per RFC 7208 §3.3, so per-record anchoring is safe). This also removes a latent bug where the old greedy join pulled unrelated TXT records (e.g. vendor verification strings) into the parsed SPF string, and makes the "Multiple SPF records" permerror count from actual records rather than substring occurrences.

## [3.9.0] - 2026-06-03

Scoring-policy release: the `enterprise_mail` profile gate now requires enforcing DMARC behind a managed provider rather than any auto-provisioned control. This reselects the per-profile weight table for a large share of managed-mail domains (membership shift only — the scoring math is unchanged), so per-domain scores move within a bounded band and `SCORING_MODEL_VERSION` advances to `1.2.0`.

### Changed

- **`enterprise_mail` profile now requires enforcing DMARC, not provider + any auto-provisioned control.** The detected profile selects the per-profile scoring weight table, and `enterprise_mail` applies a stricter lens (heavier DMARC/DNSSEC/DKIM weighting). The gate was `enterprise provider + any one of {DKIM, MTA-STS, BIMI} present` — but Google Workspace and M365 auto-provision DKIM, so `provider + DKIM` was nearly automatic and over-classified ordinary managed-mail domains as enterprise. The gate is now `enterprise provider + enforcing DMARC (p=quarantine|reject)` — enforcement is a deliberate maturity choice, never auto-provisioned. `check-dmarc` sets the structured `controlPresent` signal to mean "DMARC is an active anti-spoofing control" (enforcing; `p=none` is monitoring-only → `false`; DNS failure → `undefined`), and `detectDomainContext` reads it (no finding-prose matching). **Measured** on a 379-domain portfolio sample: `enterprise_mail` classification dropped from 248 (65%) to 106 (28%); all reclassified domains move to `mail_enabled` (a slightly more lenient lens) with a **per-domain score impact ≤2 pts (same-config, local measurement)** — the two weight tables are close, and on prod (which overrides core weights via `SCORING_CONFIG`) the profile delta reduces to the protective/hardening weights, so local ≤2 is a conservative upper bound. `SCORING_MODEL_VERSION` → `1.2.0`.

## [3.8.0] - 2026-06-03

Scoring-honesty release: profile detection now keys on observed controls rather than a `passed` flag or finding prose, and a SERVFAIL apex is reported as a distinct "DNS resolution broken" state instead of a fabricated low score. These **do** shift some per-domain scores (bounded ~±2 pts via profile reselection), so `SCORING_MODEL_VERSION` advances to `1.1.0`.

### Fixed

- **Profile detection now keys on an active control, not a bare `passed`/finding prose.** `detectDomainContext` (which selects the per-profile scoring weight table) inferred a control as "present" from `result.passed === true` for MTA-STS/BIMI/SSL/CAA and a brittle text regex for DKIM/MX. But `passed` is `true` for an absent-but-not-penalized control (e.g. MTA-STS on a non-mail domain), so most domains were mis-read as having hardening present. Checks now emit a structured `controlPresent` tri-state on `CheckResult` — `true` (active record observed: real mail MX, non-revoked DKIM key, MTA-STS policy record, DMARC-enforcing BIMI, reachable HTTPS, CAA records), `false` (definitively absent/inactive: no/null MX, all-revoked DKIM, non-enforcing BIMI), `undefined` (lookup failed) — and detection reads that instead. **Measured effect** on a 90-domain portfolio sample: `enterprise_mail` over-classification dropped from **87% → 62%** (the residual reflects the enterprise definition — provider + any one active control — which Google Workspace/M365 satisfy by auto-provisioning DKIM), with a **bounded per-domain score impact (~±2 pts, mean +0.69)** on the dominant `enterprise_mail ↔ mail_enabled` transition, since the profile only selects a weight table — scoring math is unchanged. `SCORING_MODEL_VERSION` → `1.1.0`. Sets `controlPresent` in the six checks `detectDomainContext` consumes (`mx`, `dkim`, `mta_sts`, `bimi`, `ssl`, `caa`); `buildCheckResult` gains an optional `controlPresent` argument. (Supersedes the reverted prose-matching attempt.) (#348)
- **`controlPresent` preserved through scan_domain post-processing.** Two post-processing rebuilds fed the score-bearing profile detection but used a 2-arg `buildCheckResult` that silently dropped `controlPresent`: `mergeTlsFinding` (a legacy-TLS-but-reachable host had its `ssl` `controlPresent` flipped `true → undefined`, flipping `sslPass` false and shifting the detected profile in prod) and `applyProviderDkimContext`. Both now thread the original `controlPresent` through. (#348)
- **SERVFAIL apex now reported as a distinct "DNS resolution broken" state.** A domain whose apex returns SERVFAIL (RCODE 2) previously fell through to the full check matrix and was scored as if it resolved, producing a misleadingly low grade for what is actually an unmeasurable state. `scanDomain` now surfaces a dedicated broken-resolution result; a `cd=1` (checking-disabled) retry distinguishes a DNSSEC-bogus apex (clears with validation off) from a genuinely broken delegation. The query-cache key stays byte-identical for existing callers (the `:cd1` suffix is appended only when checking is disabled). (#349)

## [3.7.0] - 2026-06-03

Scoring-output transparency and DNS-integrity severity refinement. No domain scores or grades change in this release: the DNSSEC reclassification adjusts a severity _label_ only (the −40 score penalty is preserved), and the new scan-output fields are additive.

### Added

- **Scan output now carries a scoring-model version + config fingerprint.** Every structured scan result includes `scoringModelVersion` (a semver for the scoring _policy_, distinct from the package/server version — bump it whenever weights, thresholds, severities, or the `passed` rule change) and `scoringConfigHash` (a deterministic FNV-1a fingerprint of the effective `SCORING_CONFIG`, so an override is captured). The full human-readable report gains a `Scoring model: v<X>` footer. This makes "the numbers moved between two scans" explainable by design — a dated report records exactly which scoring policy produced it. Inaugural version: `1.0.0`. (`src/lib/scoring-version.ts`)
- **`resolves` is now exposed on the structured (wire) output.** The non-resolving short-circuit's `resolves: false` marker (previously internal-only) is now an additive-optional field on `StructuredScanResult`, so downstream consumers can exclude non-resolving domains from aggregates without inferring it from `grade === 'N/A'`.

### Changed

- **Adaptive-weights `scoringNote` no longer implies a score effect.** Adaptive weighting is telemetry-only (not score-bearing), but the note read like _"DNSSEC carried less weight because similar domains rarely have issues there"_ — describing a reweighting that never touched the returned score. The note is now framed as an explicit non-scoring/experimental observation and states plainly it did not affect the scan's score. Wording-only; no scoring math changed.
- **DNSSEC-absent severity decoupled from its score penalty.** A fully unsigned public zone now surfaces as a **`high`** finding instead of `critical` — DNSSEC is one of several DNS integrity controls, not a sole baseline, so it doesn't warrant the top triage tier. The score impact is unchanged: a new numeric `penaltyOverride` on finding metadata (honored by `computeCategoryScore`) keeps the heavy −40 deduction the prior `critical` label carried, so the `dnssec` category still scores **60** (grade and overall score are unaffected). This corrects the severity-distribution inflation where DNSSEC alone drove ~94% of audited domains to carry a `critical`, without weakening the score-side stance grounded in NIST SP 800-81r3 / RFC 9364 (BCP 237). (#345)

### Fixed

- **`scan_domain` no longer fabricates a posture for domains that don't exist.** A domain whose apex returns NXDOMAIN (RCODE 3) was run through the full check matrix and scored ~56/D+ from "absence = missing control" findings — a misleading grade for an unregistered name. `scanDomain` now probes the apex `NS` record first and short-circuits to a dedicated non-resolving result (`grade: 'N/A'`, `resolves: false`, no fabricated findings or per-category scores; maturity "Does not resolve"). The probe is **fail-open**: only a confirmed NXDOMAIN short-circuits — timeouts/network errors and SERVFAIL/NOERROR fall through to the normal matrix, so a transient or DNSSEC-bogus failure is never mistaken for "does not exist". The `NS` lookup is shared with the `ns` check via the scan's query cache (no extra round trip on resolving domains). Aggregators should exclude `resolves === false` results. Standalone `check_*` tools are unaffected (scan-orchestration scope only). (#345)

### Documentation

- **Corrected the `CLAUDE.md` rate-limit note to HTTP 429.** The contributor guide stated rate-limit/quota responses were "HTTP 200 + JSON-RPC `code: -32029` — not 429"; in fact every rate-limit and per-tier quota path in `src/mcp/execute.ts` returns `httpStatus: 429` with the JSON-RPC `-32029` error carried in the response body and a `retry-after` header (as asserted by `test/index.spec.ts`). Documentation only — no runtime behavior changed. (#343)

## [3.6.0] - 2026-06-02

### Changed

- **Dependency refresh — no runtime or scoring impact.** Semver-compatible npm bumps: `wrangler` 4.96.0, `zod` 4.4.3, `vitest` 4.1.8, `@cloudflare/vitest-pool-workers` 0.16.11, `@cloudflare/workers-types` 4.20260602.1, `tldts` 7.4.2, `tsup` 8.5.1, `typescript-eslint` 8.60.1; plus Cargo patch bumps for `bv-wasm-core` (`wasm-bindgen` 0.2.122, `serde_json` 1.0.150, `memchr` 2.8.1, `bumpalo` 3.20.3). `npm audit` clean. (#335)
- **Toolchain upgraded to TypeScript 6.0 and ESLint 10 (major).** `typescript` 5.9.3 → 6.0.3 (root + `@blackveil/bv-whois`), `eslint` 9.39.3 → 10.4.1. **`engines.node` raised to `>=22.13.0`** (ESLint 10's floor on the 22.x line) — self-hosters must build on Node ≥ 22.13. ESLint flat config and the strict tsconfig needed no changes. (#336)
- **`@blackveil/dns-checks` type declarations are now generated by `tsc` instead of tsup's bundler.** TypeScript 6.0 promotes deprecated compiler options to hard errors (`TS5101`), and tsup's DTS path unconditionally injects a deprecated `baseUrl`. The package now emits per-file `.d.ts` via `tsc --emitDeclarationOnly` (the `.`, `./scoring`, `./whois` export entry points are unchanged); the root worker/CLI build, which ships no public types, no longer emits declarations. No published runtime behavior changes. (#338)

### Fixed

- **`scan_domain` no longer fails catastrophically when the scoring path throws.** The post-processing fallback in `scanDomain` re-ran the same `computeProfileAwareScanScore` call, so a failure inside the scoring path (e.g. a `ReferenceError` from a stale/mismatched bundle) threw a second time and — with no outer guard — crashed the entire scan into a generic "unexpected error" for every domain, also taking down `batch_scan`, `compare_domains`, `generate_fix_plan`, and `map_compliance`. The fallback scoring is now guarded: on a scoring failure the scan returns the completed check findings and per-category scores with the overall score/grade marked unavailable (`grade: 'N/A'`, maturity `Unscored`) instead of failing the whole tool.
- **`check_authoritative_dns_infra` and `check_root_server_set` degrade gracefully when the infra probe is unavailable.** Called standalone (not via `scan_domain`'s `safeCheck` wrapper), a non-OK/5xx response or network error from the infrastructure probe surfaced as a hard client error (`Invalid infra probe response: … returned HTTP 503`). They now return an inconclusive `CheckResult` (`checkStatus: 'error'`, excluded from scoring, with an info-level "probe unavailable" finding) — matching the binding-absent path and the recon-tool fail-soft convention. The probe-available path (production) is unchanged.
- **Disambiguated the two `baseline` parameters.** `compare_baseline` (policy/requirements **object** for compliance enforcement) and `analyze_drift` (prior-scan **string** reference — a ScanScore JSON or `"cached"`) both expose a param named `baseline` with different shapes. Their `inputSchema` descriptions and tool JSDoc now state the distinction explicitly, and passing a string to `compare_baseline` returns an `Invalid baseline: …` error that points the caller to `analyze_drift`. No accepted types changed.

## [3.5.1] - 2026-06-01

Patch release formalizing the 2026-06-01 production deploy (`@blackveil/dns-checks` 1.3.12): cache-key correctness, workerd body-discipline in the HTTP-reading checks, and scoring-documentation reconciliation. No score changes.

### Fixed

- **Profile-aware overall scoring is now the canonical package path.** `computeProfileAwareScanScore()` exposes the profile-detected overall-score assembly from the package root and scoring subpath, and `scan_domain` now uses it for default `auto` scoring so web-only/non-mail domains are not scored through the mail-enabled no-context path. (`@blackveil/dns-checks` 1.3.12 → 1.3.13)
- **Cache keys now thread the `@blackveil/dns-checks` version.** Scan/check results were keyed by `SERVER_VERSION` only, so a scoring-only `@blackveil/dns-checks` deploy that didn't bump `SERVER_VERSION` kept serving pre-deploy scores until the cache TTL expired. Keys are now `cache:v<serverVersion>-dc<dnsChecksVersion>:…` (`src/lib/cache.ts`), so bumping **either** version cold-starts the cache. (`@blackveil/dns-checks` 1.3.11 → 1.3.12)
- **workerd body-discipline in HTTP-reading checks.** `check_bimi`, `check_mta_sts`, `check_http_security` (including the GET fallback), and subdomain-takeover analysis read only response headers on some redirect / `!ok` / oversize paths without consuming or cancelling the response body, producing "stalled HTTP response was canceled" workerd log noise. Added `response.body?.cancel()` on every unread path.

### Docs

- Reconciled the documented DNSSEC Core weight to the live value (**10**) across `IMPORTANCE_WEIGHTS`, the `@deprecated` `CORE_WEIGHTS`, the flat `DEFAULT_SCORING_CONFIG.weights` map, and the `CLAUDE.md` scoring headline — all non-score-bearing surfaces, no score change. Clarified in `docs/scoring.md` that `auto` mode scores via `config.coreWeights` (not the `mail_enabled` profile), which matters under the production `SCORING_CONFIG` override (where the `auto` path's DNSSEC weight is 7).

## [3.5.0] - 2026-05-31

Scoring-contract recalibration aligning email-authentication and DNS-integrity severities with NIST SP 800-81r3, plus a new impersonation-aware DMARC escalation. Scores and finding severities shift for some domains — see notes below.

### Changed

- **DMARC and SPF severities recalibrated down to reflect standalone risk.** "No DMARC record found" is now **high** (was critical) and "DMARC policy set to none" is now **medium** (was high); SPF "Too many DNS lookups" (>10 lookups → `PermError`) is now **high** (was critical). These reflect the true standalone impact of each gap — a missing DMARC record on a domain with no active impersonation is a serious monitoring gap, not an in-progress compromise. The critical rating is now reserved for the corroborated impersonation case (below).
- **DNSSEC absence no longer zeroes the DNSSEC category.** Per NIST SP 800-81r3, DNSSEC is a baseline DNS-data-**integrity** control within a defense-in-depth model, not a category-defining missing control like an absent SPF on a mail domain. "DNSSEC not enabled" remains a **high**-severity Core finding (the category takes a proportionate penalty → ~75) but no longer sets `missingControl: true`, which previously zeroed the whole DNSSEC category. DNSSEC stays a weighted Core control; absence is now scored as a real-but-proportionate integrity gap rather than a catastrophic zero.

### Added

- **Impersonation-aware DMARC escalation in `scan_domain`.** When a mail-sending domain (has MX, not a no-send policy) has weak or absent DMARC **and** active lookalike/impersonation domains are detected (a medium-or-higher `lookalikes` finding), the demoted DMARC finding is re-escalated to **critical** in post-processing (`escalateDmarcForImpersonation`). This restores the critical rating precisely for the brand-justified case — weak DMARC enforcement plus a real spoofing channel — rather than applying it to every domain with a DMARC gap.
- **`impersonation_weak_dmarc` category-interaction rule** (`src/lib/category-interactions.ts`): the score-penalty counterpart to the label escalation, firing on the same signal (`lookalikes ≤ 85` + post-escalation `dmarc ≤ 60` → −8 overall). Keeping the label escalation and the score penalty on the same signal ensures a critical DMARC label never ships without a matching score consequence.

### Fixed

- **Webhook alert delivery is now time-bounded.** `sendAlert()` in `src/lib/alerting.ts` issued its webhook `POST` with no `AbortSignal`, so a stalled alert endpoint could hang the 15-minute cron. Added `signal: AbortSignal.timeout(5000)` (fail-open via the existing try/catch), matching the timeout discipline of every other outbound `fetch`.

### Changed

- **CI deploy jobs are explicitly fenced off.** `publish.yml` and `deploy-hook.yml` deployed the public `wrangler.jsonc` without the private-config injection that `npm run deploy:prod` performs, so an enabled CI deploy would have shipped a worker missing all KV/D1/R2/Analytics/service bindings. Both deploy jobs now fail loudly directing operators to the manual deploy path (private bindings live in the gitignored `.dev/` overrides, unavailable in CI).
- **`server.json` version is auto-synced on release.** The `publish.yml` version-bump job now updates `server.json` and includes it in the committed file set, closing a manual, forgettable step.

### Docs

- Documented the Cloudflare Workers subrequest ceiling (Free 50 / Paid 1000) in `CLAUDE.md` for BSL self-hosters; noted why `@vitest/coverage-v8` cannot run under the workers-pool runtime.

## [3.4.0] - 2026-05-30

### Added

- **`check_dnskey_strength` — DNSKEY signing-algorithm strength audit (RFC 8624).** New scored tool (hardening tier, included in `scan_domain`) that grades each published DNSKEY algorithm — flagging deprecated RSA/SHA-1 and DSA, rewarding ECDSA P-256 / Ed25519 — independent of whether the DNSSEC chain validates. Tool count 77 → 78.

## [3.3.29] - 2026-05-29

### Fixed

- **Tool-quality batch (5 issues found running tools against a live, well-configured domain).** Version bump busts the version-keyed KV cache so stale outputs are evicted on deploy.
  - **`generate_spf_record` no longer emits a mail-breaking empty record.** Previously, for a domain with a healthy `-all` SPF (e.g. ip4 blocks + includes) and no `include_providers` argument, the generator detected zero mechanisms — because the underlying SPF check only attaches `includeDomains` metadata to `~all`-style findings — and returned `v=spf1  -all` (double space, zero mechanisms) with an empty `warnings` array. Publishing that would hard-fail ALL of the domain's legitimate mail. Now the generator reads the live SPF record directly and preserves **every** authorizing mechanism verbatim (ip4, ip6, a, mx, include, exists, redirect=), layers in any `include_providers`, and — as a hard safety net — refuses to emit a bare `v=spf1 -all`: if no mechanisms are detected and none are supplied, it returns a neutral `v=spf1 ?all` placeholder plus a loud warning. Double-space defect fixed (single-space join). DNS-lookup-limit counting now correctly excludes ip4/ip6.
  - **`generate_mta_sts_policy` now auto-detects MX from DNS.** The schema documents "Omit to detect from DNS", but the tool only parsed MX hosts out of MTA-STS check findings and otherwise emitted a `mail.example.com` placeholder with a "No MX hosts found" warning even when the domain clearly had MX records. It now queries MX directly (sorted by priority, null-MX `.` ignored), falling back to finding-text parsing, and only warns when the domain genuinely has no MX.
  - **`explain_finding` returns specific content for severity-status findings.** The `EXPLANATIONS` map is keyed inconsistently (`_PASS/_FAIL/_WARNING/_MISSING` for SPF/DMARC/DNSSEC; `_HIGH/_MEDIUM/_LOW/_INFO` for MX/SSL), but real scan findings carry severity statuses (e.g. DNSSEC + `high`), so the literal `TYPE_STATUS` lookup missed the FAIL-style entries and fell through to the generic "Security Check Complete" stub. A status-class fallback ladder now maps failing statuses → FAIL/MISSING/CRITICAL/HIGH, warning statuses → WARNING/MEDIUM/LOW, and healthy statuses → PASS/INFO. Added minimal entries for `DANE`, `TLSRPT`, and `BIMI` (previously only `DANE_HTTPS` existed).
  - **`check_authoritative_dns_infra` no longer reports a probe-side reachability failure as a HIGH domain finding.** When the BV_INFRA_PROBE cannot reach the target at all (UDP/53 `false` with every other capability inconclusive), that reflects a probe/vantage limitation, not the domain refusing service. UDP/53 and TCP/53 reachability failures are now demoted to inconclusive unless the probe proved contact another way (e.g. TCP answered while UDP was blocked, or an authoritative response was observed) — in which case they remain HIGH.
  - **`check_nsec_walkability` no longer false-positives on unsigned zones.** NSEC/NSEC3 records only exist in DNSSEC-signed zones, but the tool reported any domain without an NSEC3PARAM record as "fully walkable" (HIGH) — including unsigned zones that have no NSEC chain at all. The check now gates on DNSSEC being enabled (DNSKEY, with DS as a backstop): unsigned zones return an info "walkability N/A — zone not DNSSEC-signed" finding, and the HIGH walkable finding only fires when the zone IS signed but publishes no NSEC3PARAM.

## [3.3.28] - 2026-05-29

### Removed

- **Spamhaus ZEN dropped unconditionally from the RBL/DNSBL provider sets.** bv-mcp queries DNSBLs through shared public resolvers, where Spamhaus ZEN returns rate-limit/refused codes (`127.255.255.252/.254/.255`) that are indistinguishable from a real `127.0.0.x` listing — producing false "clean"/"listed" verdicts. The previous gate (`hasReliableSpamhausPath`, driven by `BV_DOH_TOKEN`) was a no-op for ZEN: the secondary-resolver token only drives empty-result confirmation in the DoH transport, it never reroutes the ZEN lookup, so the token can never make ZEN reliable here. ZEN is therefore removed entirely — neither queried nor counted:
  - `check_rbl`: `RBL_ZONES` 8 → 7 (`zen.spamhaus.org` removed); "clean on N RBLs" and `zones` metadata reflect 7. Dead Spamhaus quota/return-code decoding removed.
  - `check_mx_reputation` / `buildDnsblZones()`: ZEN excluded; the `hasReliableSpamhausPath` parameter/branch dropped. Tool description updated to "7 DNS-based Real-time Blocklists".
  - `hasReliableSpamhausPath()` and `SPAMHAUS_ZEN_ZONE` removed from `src/lib/dns-types.ts` (now unreferenced).
  - Version bump busts the version-keyed KV cache so stale ZEN-inclusive results are evicted on deploy.

## [3.3.27] - 2026-05-28

### Fixed

- **`map_supply_chain` PUBLIC_SUFFIX_SECOND_LEVEL: missing Japanese 2LDs.** `rakuten.co.jp` reported `ad.jp` as a "DNS hosting provider" — `ad.jp` is a JPRS-managed registry suffix for network-administration entities, not a provider. The original set covered `co/ac/ne/or/go.jp` but missed `ad.jp` / `ed.jp` (primary+secondary education) / `gr.jp` (groups) / `lg.jp` (local government), so any NS at a 3-label JP host collapsed to the registry suffix instead of the operator's registrable domain. Added the four. Surfaced by a second-round 8-domain sweep. (#290)

### Added

- **`map_supply_chain` catalog batch 2: Symantec Email Security.cloud + Campaign Monitor.**
  - **Symantec Email Security.cloud (MessageLabs)** — enterprise email gateway (same product class as Proofpoint/Mimecast/Trellix). MX `*.messagelabs.com` and SPF `spf.messagelabs.com` now resolve to "Symantec Email Security.cloud" instead of raw critical rows. Observed on bbc.co.uk.
  - **Campaign Monitor** — newsletter/transactional ESP. SPF `*.createsend.com` now resolves to "Campaign Monitor". Observed on netflix.com. (#290)

## [3.3.26] - 2026-05-28

### Fixed

- **CodeQL alerts uncovered by v3.3.25's scope tightening — fix the code, not the rule.** Scoping CodeQL to the deployed surface (#288) surfaced 12 pre-existing real alerts that test-file noise had been hiding. All fixed at the source so they auto-resolve on the next `main` analysis:
  - **`js/polynomial-redos`** in `packages/dns-checks/src/checks/caa-analysis.ts` — the single CAA-record regex `/^(\d+)\s+(\S+)\s+"?([^"]*)"?\s*$/` had `[^"]*` overlapping the trailing `\s*$`, giving polynomial backtracking (CWE-1333). Split into an anchored prefix match `/^(\d+)\s+(\S+)\s+/` plus a slice-and-strip step — no adjacent unbounded quantifiers; all 26 CAA + scoring + check-caa tests still pass.
  - **`js/polynomial-redos`** in `packages/dns-checks/src/scoring/model.ts` `MISSING_CONTROL_REGEX` — the `no\s+.+\s+record` gap had two overlapping unbounded quantifiers. Replaced with a bounded gap `[^\r\n]{1,64}` (well above any real finding phrase).
  - **`js/regex/missing-regexp-anchor`** in `src/tenants/discovery/mx-platform-detector.ts` (4 alerts) — `platform()` was substring-matching MX exchange hosts on a joined string (would match `protection.outlook.com.evil.example`). Replaced with per-record host extraction and proper suffix matching (`host === suffix || host.endsWith('.' + suffix)`) — eliminates the regexes entirely and is strictly more precise.
  - **`actions/missing-workflow-permissions`** (5 alerts) — `ci.yml`, `ci-contract.yml`, `repo-hygiene.yml`, `security.yml` lacked an explicit `permissions:` block, so `GITHUB_TOKEN` defaulted to repo-wide read+write. Added top-level `permissions: contents: read` to each (verified no job uses write operations beyond CodeQL, which keeps its own elevated job-level `permissions:`).

## [3.3.25] - 2026-05-28

### Added

- **`map_supply_chain`: Microsoft first-party SPF infra (`*.msft.net`).** `_spf-ssg-a.msft.net` (used by microsoft.com's own SPF) surfaced as a raw critical row; the Microsoft 365 SPF pattern now also matches `*.msft.net` so it resolves to Microsoft 365. Last raw-hostname residual from the catalog sweep.

### Changed

- **CodeQL scoped to the deployed surface (`src/` + `packages/`).** New `.github/codeql/codeql-config.yml` adds `paths-ignore` for `test/`, `scripts/`, and `**/*.{spec,test}.ts`, wired into `security.yml`'s `init`. The `security-extended` suite was flagging ~30 false positives in non-shipping code — `js/incomplete-url-substring-sanitization` on Vitest mock-fetch routers and plain substring assertions, `js/file-access-to-http` on the chaos harness, `js/regex/missing-regexp-anchor` on fixtures — which produced a perpetual red "CodeQL" check on every PR. Production URL/regex handling in `src/`/`packages/` is still fully scanned; the pre-existing test/script alerts auto-resolve on the next main analysis.

## [3.3.24] - 2026-05-28

### Added

- **`map_supply_chain` provider catalog batch (#286) — raw hostnames now resolve to vendor names.** A 16-domain sweep found many well-known SPF/MX/NS hosts surfacing as raw `critical`/`high` rows instead of a vendor. Added/extended `DETECTION_RULES`:
  - **Google (C1/C2):** MX now also matches `*.googlemail.com`; SPF now also matches Google's `_netblocks{,2,3}.google.com` internal includes — both previously surfaced as raw rows alongside the detected Google Workspace.
  - **SPF senders (C3):** Zendesk (`mail.zendesk.com`), Marketo (`mktomail.com`), Statuspage (`stspg-customer.com`), Salesforce Marketing Cloud (`*.exacttarget.com`), Salesforce Pardot (`*.pardot.com`), Qualtrics (`*.qualtrics.com`), SparkPost (`*.sparkpost.com`), Alibaba Mail (`*.aliyun.com`); Mailchimp Transactional now also matches `spf.mandrillapp.com` (was `*.mcsv.net` only).
  - **NS hosts (C4):** Azure DNS (`*.azure-dns.{com,net,org,info}` — collapses 4 rows → 1), Netlify DNS, Vercel DNS, Oracle Cloud DNS (`*.oraclecloud.net`), Salesforce DNS, Alibaba DNS.
  - **MX hosts (C5):** Trellix Email Security now also matches MX `*.fireeyecloud.com` (was SPF-only); Cloudflare Email Security (`*.cf-emailsecurity.net`).
  - **SPF macros (M1):** Proofpoint SPF selectors/macros (`*.pphosted.com`, incl. `%{…}.spf.has.pphosted.com`) and Valimail (`*.vali.email`, incl. macro forms) resolve to the vendor instead of the raw macro string — the suffix match handles both static and macro includes. (#286)

## [3.3.23] - 2026-05-28

### Fixed

- **`map_supply_chain` shadow_service signal — three correctness fixes (surfaced by a 16-domain fact-check sweep).**
  - **MX corroboration (B2):** the shadow_service check considered only TXT-verification + SPF providers, so a service discovered via MX + SRV (e.g. Microsoft 365 SIP, Google Workspace) was falsely flagged "undocumented or unauthorized". It now also corroborates against MX-detected providers. (Observed: nytimes.com flagged "Google Workspace discovered via SRV…" while Google Workspace was its MX provider.)
  - **Self-hosted SRV (B3):** a SRV record whose target is on the scan's own registrable domain is the org's own service, not a third party — no longer flagged. (Observed: microsoft.com→`sipdog3.microsoft.com`, `<redacted>`→`xmpp.<redacted>`, oracle.com→`vcse.dtvlb.oracle.com`.)
  - **Dedup (B1):** the same provider discovered across multiple SRV prefixes now emits a single signal (mirrors the #261 dedup for stale_integration / security_tooling). (Observed: oracle.com emitted the `vcse.dtvlb.oracle.com` shadow_service twice.)
  - SRV targets are now normalized (trailing dot stripped, lowercased) and the originating target is carried so the self-domain check works. (#285)

## [3.3.22] - 2026-05-28

### Added

- **`map_supply_chain`: email-RECEIVING providers from MX.** The tool passed `mxHosts: []` to `detectProviders`, so the MX operator that receives all inbound mail — one of the most material third-party dependencies — was invisible. MX is now queried and attributed via a new `matchProviderForMxHost` (mirrors the SPF/NS match helpers, shared `DETECTION_RULES` SSOT); unrecognized exchanges collapse to their registrable parent (skipping self-hosted), via a new `addUnrecognizedHostsByParent` helper that also de-dups the NS path. New source `mx` → role `email-receiving`, trust `critical`. (#283)
- **`map_supply_chain`: web CDN attributed as a dependency (#283).** The CDN fronting the primary web property (detected elsewhere as `scan.cdnProvider`) was never joined into the dependency map, so a domain's entire web edge — e.g. AWS CloudFront fronting kiwibank.co.nz — was invisible. The tool now attributes it as a `critical` dependency via the shared, bounded, fail-soft `detectCdnFromAsn` (apex A-record → origin ASN; DoH-only, no HTTP probe — keeps the standalone tool probe-light). An optional `precomputedCdn` option lets a future scan-integration caller pass the richer header-derived value and skip the ASN lookup; header-based attribution stays exclusively in the scan path. Closes #283. (#283)
- **`map_supply_chain`: low-trust cloud-hosting ASN tier (noise-guarded).** New `ASN_TO_HOSTING` map (AWS/GCP/Azure/OVH/DigitalOcean/Hetzner/Vultr) + `mapAsnToHosting` + `detectHostingFromAsn`, kept strictly distinct from the CDN tier (cloud ASNs host arbitrary compute and must never drive CDN attribution — AS16509 stays out of `ASN_TO_CDN`). A cloud-hosting dependency is attributed **only when no CDN fronts the origin** (the CDN is the meaningful edge dependency; the origin host behind it is shared infra), emitted at **`low`** trust with a `shared_hosting` caveat signal so every EC2-hosted site doesn't get a critical AWS row. `detectCdnFromAsn`/`detectHostingFromAsn` now share a private `detectFromAsn(ips, doh, map)` skeleton. (#283)

### Fixed

- **Stale comment in `check-http-security.ts`.** The Cloudflare-detection docblock claimed "True CF customers now go undetected" — outdated since the v3.3.20 ASN tier closes the CF case (apex A-record → AS13335 → "Cloudflare", immune to the `server:` rewrite; verified live on discord.com / 1password.com). Comment corrected to point at the ASN tier; no behavior change. (#283)

## [3.3.21] - 2026-05-28

### Fixed

- **KV cache now versioned by `SERVER_VERSION` — deploys auto-bust stale results.** `check_*` and `scan_domain` results were cached by domain only, so after a deploy stale pre-deploy results kept serving until the TTL expired (the recurring "scan a fresh domain to verify the fix is live" workaround all session). New `buildCheckCacheKey` / `buildScanCacheKey` helpers in `src/lib/cache.ts` prepend `v${SERVER_VERSION}`; wired at all four cache-key sites (`handlers/tools.ts` ×2, `scan-domain.ts` ×2). Deliberate trade-off documented inline: a deploy cold-starts the cache (all keys change) — correct behavior; stale-after-deploy was the bug. (#281)
- **`check_spf`: flag SPF TXT RRsets that risk UDP truncation (#250).** Estimates the full TXT RRset wire size (`estimateTxtRrsetBytes` in `spf-analysis.ts`: `sum(12 + utf8Len(rec) + ceil(utf8Len/255))` per record) and emits a finding when it approaches (>450B, low `SPF_RRSET_LARGE`) or exceeds (>512B, medium) the 512-byte UDP limit — TCP fallback required, which legacy resolvers / restrictive middleboxes may not perform, silently breaking SPF. RFC 7208 §3.4. Reuses the already-fetched full TXT array (no new query). Closes #250. (#281)
- **`check_http_security`: CDN detection now sees vendor-specific signals across the full redirect chain (#262).** Previously only the final captured response's headers were inspected, so `x-amz-cf-id` / `via: …cloudfront` on an intermediate hop was missed (e.g. origins that redirect through an intermediate before the CDN-fronted final). The redirect follower now unions vendor-specific CDN headers across all hops; `MAX_REDIRECT_HOPS` raised 3→5. The `server` header is explicitly excluded from the carried set (v3.3.12 invariant — CF Worker egress rewrites it; a dedicated test asserts an intermediate `server: cloudflare` still yields null). Closes #262. (#281)
- **`check_lookalikes`: shared RDAP registrant org as a second same-entity signal (#263).** A domain's own defensive registrations / regional subsidiaries that use a _different_ DNS provider than the parent (so the existing shared-NS check missed them) were flagged as high/medium phishing threats (e.g. scanning xero.com flagged xero.co.nz). When a flagged lookalike shares the scan domain's RDAP registrant organisation, it's now downgraded to an `info` "likely same-entity defensive registration" finding. Net cost: one extra RDAP fetch (the scan domain's), only when ≥1 candidate reaches medium/high; candidate orgs ride the existing enrichment fetch. Fail-soft — RDAP failure keeps the calibrated threat severity (never suppresses a real threat). Cert/DKIM same-entity signals deferred. Closes #263 (focused; the cross-domain-NS supply-chain case remains open). (#281)

## [3.3.20] - 2026-05-28

### Added

- **CDN attribution: new ASN-based fallback tier closes the Akamai false-negative.** `detectCdnProvider` only caught Akamai via the optional `x-akamai-transformed` / `x-check-cacheable` headers — Akamai sites that don't send those (e.g. mit.edu, `Server: AkamaiGHost` only) returned `cdnProvider: null`. Same root cause as the Cloudflare saga (v3.3.7→v3.3.12): CF Worker egress rewrites the response `server` header to `cloudflare`, so the reliable server signal is dead from inside the Worker, and the Akamai-specific headers are optional. The new tier resolves each A-record IP to its origin ASN via team-cymru DoH (`<reversed-ip>.origin.asn.cymru.com`) and maps the ASN to a CDN provider — an origin-set signal (derived from the resolved IP, not a header) that's immune to the CF-Worker rewrite and generalizes to every CDN via one `ASN_TO_CDN` table (Akamai, Cloudflare, Fastly, Imperva, Edgecast, CDN77). **AS16509 (AWS) is deliberately excluded** — it covers all EC2/ELB, not CDN-exclusively; mapping it would false-positive every EC2-hosted app (CloudFront stays caught by the `x-amz-cf-id` header). New `src/lib/cdn-asn-detection.ts`; bounded at 3 lookups with short-circuit-on-first-match and fail-soft on DoH errors; reuses the existing DoH TXT resolver (no new dependency). Tier order in scan post-processing: header vendor-specific (primary) → Cloudflare NS+IP+cert heuristic (v3.3.17) → ASN lookup. The ASN tier runs only when prior tiers produce no attribution. Findings carry `metadata: { cdnProvider, confidence: 'heuristic', source: 'asn-lookup', asn }`. (#279)
- **`map_supply_chain`: AutoSPF catalog entry.** SPF includes matching `*.autospf.email` (AutoSPF SPF-flattening service) now resolve to `AutoSPF` instead of the raw include hostname. Surfaced by mit.edu (`include:_s00430413.autospf.email`). Same drift class as the v3.3.16 batch. (#279)

## [3.3.19] - 2026-05-28

### Added

- **Cloudflare CDN attribution: the v3.3.17 cert-issuer signal is now live (no longer dormant).** `scan_domain` post-processing sources the most-recent cert's issuer DN from bv-certstream-worker's new `/cert-meta` endpoint (via the existing `BV_CERTSTREAM` service binding) and threads it into `detectCloudflareFallback`'s 2-of-3 rule. Cloudflare customers whose attribution needs the cert signal — external DNS provider + Cloudflare edge IP + Cloudflare-issued cert = 2 signals — now correctly report `cdnProvider: "Cloudflare"` instead of `null`. The lookup is best-effort with a 5s cap: any failure/timeout (or absent binding, or a bv-certstream-worker not yet deployed with `/cert-meta`) falls back to `certIssuer: null`, degrading to the v3.3.15 NS+IP-only gate — no regression. The CDN finding's `metadata.source` now distinguishes `ns-ip-and-cert` (cert participated) from `ns-and-ip-range`, and carries `metadata.certIssuer` for transparency. Requires bv-certstream-worker deploy (bv-web PR #621) for live value; ships safely in either order. (#277)

## [3.3.18] - 2026-05-28

### Fixed

- **`check_mx_reputation` no longer produces high-severity false-positive "MX server IP listed on zen.spamhaus.org" findings when Spamhaus returns its public-resolver refusal code.** Pre-fix, any A-record answer from a DNSBL query was treated as "listed" — including Spamhaus's `127.255.255.254` operational code, which means "public/open resolver — query refused", NOT "this IP is listed". The scanner runs through Workers' DoH (a public resolver), so Spamhaus refused every query and the scanner consistently surfaced false-positive listings on shared-mail-platform IPs (most visibly the SMX NZ shared IP that every NZ domain inheriting that infra got flagged for). New 3-state classifier `classifyDnsblAnswers(answers)` distinguishes real listings (`127.0.0.2-11`) from operational codes (`127.255.255.252` typo / `127.255.255.254` public-resolver refusal / `127.255.255.255` rate-limit) and from anomalous values (loopback `127.0.0.0-1`, non-127.x). Inconclusive results emit info-severity findings with the raw return codes and explicit "verify out-of-band at check.spamhaus.org" guidance — no high-severity false positive. Real listings still surface even when other zones are inconclusive (mixed-state). Same drift class as the v3.3.13 GSC / OneTrust dedup and v3.3.8 M365 fix: a heuristic that treated "got data back" as "got the data I assumed" without parsing the actual value. (#275)

### API change

- `analyzeDnsblResults` signature widened: `{ zone, listed: boolean }[]` → `{ zone, status: DnsblStatus, returnCodes?: string[] }[]`. New exports from `src/tools/mx-reputation-analysis.ts`: `classifyDnsblAnswers`, `DnsblStatus`, `DnsblZoneResult`.

## [3.3.17] - 2026-05-28

### Added

- **`map_supply_chain`: Foundation DNS multi-TLD collapse.** New `DETECTION_RULES` entry treats `*.foundationdns.{com,net,org}` NS hosts as one `Foundation DNS` provider row rather than three. Same drift class as v3.3.13 UltraDNS / v3.3.15 NS1+Dyn / v3.3.16 Google Cloud DNS — additive, surfaced by the post-v3.3.16 fact-check on shopify.com. (#273)
- **`detectCloudflareFallback` — new 2-of-3 signal rule for Cloudflare CDN attribution.** Replaces v3.3.15's strict-AND `detectCloudflareViaNsAndIp` (kept as `@deprecated` wrapper to preserve the old NS+IP-only contract for any downstream consumers). Three signals: (A) NS all on `*.ns.cloudflare.com`; (B) at least one A-record IP in a published Cloudflare range; (C) TLS cert issuer matches `/cloudflare/i` (catches `Cloudflare Inc ECC CA-3`, `Cloudflare Origin SSL ECC Issuer ECC`). Two of three required → low false-positive risk, catches Cloudflare customers using external DNS providers. (#273)

### Known limitation

- **Cert-issuer signal is wired but DORMANT in production.** Cloudflare Workers' `fetch()` API does not expose peer-cert metadata, and `checkSsl` in `@blackveil/dns-checks` is a thin HTTPS-reachability + HSTS wrapper that does not capture cert issuer. The scan_domain call site for `detectCloudflareFallback` invokes with `certIssuer: null`, so attribution still degrades to NS+IP-only behavior (same as v3.3.15) for live scans. The 2-of-3 logic is fully unit-tested (12 new specs) and ready to activate when a cert source is plumbed — likely future work via a separate infra probe (crt.sh / certificate-transparency lookup). When that lands, Cloudflare customers like shopify.com (Foundation DNS for NS, Cloudflare for CDN) will start showing `cdnProvider: "Cloudflare"` automatically — no further code change required. (#273)

### Changed

- **`detectCloudflareViaNsAndIp` short-circuit semantics preserved in the deprecated wrapper, NOT in the new function.** Old wrapper returns `null` on empty `nsHosts` or empty `aRecords`. New `detectCloudflareFallback` treats empty inputs as "signal absent (0)" under the 2-of-3 rule, so `(NS=CF, A=[], certIssuer=CF)` attributes via 2 signals. Defensible semantics under the new rule; locked in by regression test. The wrapper preserves the old contract.

## [3.3.16] - 2026-05-28

### Added

- **`map_supply_chain`: four new `DETECTION_RULES` entries surfaced by the spotify.com fact-check round.** Same drift class as v3.3.13/v3.3.15 catalog work — additive, no behavior change for domains that don't match. The v3.3.13 `matchProviderForSpfInclude()` + v3.3.15 `matchProviderForNsHost()` helpers consume `DETECTION_RULES` directly, so each entry lights up both attribution AND multi-record dedup paths. (#271)
  - **Google Cloud DNS** — NS pattern `*.googledomains.com` (e.g. `ns-cloud-a{1-4}.googledomains.com`). Was: raw `googledomains.com`.
  - **HubSpot** — SPF pattern `*.hubspotemail.net` (e.g. `21894833.spf06.hubspotemail.net`). Was: raw include hostname.
  - **Mailchimp Transactional** — SPF pattern `*.mcsv.net` (Mailchimp's transactional / Mandrill infrastructure; distinct from marketing on `mailchimp.com`). Was: raw `servers.mcsv.net`.
  - **Salesforce** — SPF pattern `(^|.)salesforce.com$`, anchored to avoid colliding with Pardot endpoints (`et._spf.pardot.com`). Was: raw `_spf.salesforce.com`. Regression test pins that Pardot rows surface separately when both Salesforce and Pardot includes are present.

## [3.3.15] - 2026-05-28

### Added

- **`map_supply_chain`: NS1 (IBM) and Dyn (Oracle) DNS providers now collapse across their sibling TLDs.** Same drift class as the v3.3.13 UltraDNS multi-TLD fix. NS1 uses both `*.ns1.com` and `*.nsone.net`; Dyn uses both `*.dyn.com` and `*.dynect.net`. Both now surface as one row per provider rather than two. (#269)
- **`map_supply_chain`: Oracle Cloud Email DETECTION_RULES entry.** SPF includes matching `(_c|_s\d+)\.oraclecloud\.com` now resolve to friendly `Oracle Cloud Email` instead of the raw include hostname. Same single-source pattern as the v3.3.8 M365 / v3.3.13 Trellix entries — the v3.3.13 `matchProviderForSpfInclude()` helper picks it up automatically. (#269)
- **`scan_domain`: NS-based Cloudflare CDN attribution as a heuristic fallback.** v3.3.12 dropped header-based Cloudflare detection because CF Workers' outbound `fetch()` rewrites the response `server` header on every response (making header-based detection unreliable from within a CF Worker). v3.3.15 adds a fallback heuristic that runs ONLY when header detection returned null: when BOTH (a) the domain's NS records all match `*.ns.cloudflare.com` AND (b) at least one A record falls within Cloudflare's 15 published edge IPv4 ranges (`cloudflare.com/ips/`), attribute the CDN as Cloudflare with `confidence: 'heuristic'` in finding metadata. Implementation lives in new pure-TS helper `src/lib/cdn-fallback-detection.ts` (no external deps); invoked from scan post-processing AFTER `check_http_security` runs. The header detector (`detectCdnProvider`) stays header-only by design. Real Cloudflare customers like ietf.org and ird.govt.nz, which previously surfaced as `cdnProvider: null`, now correctly show `'Cloudflare'`. (#269)

### Changed

- **Internal: NS-host dedup refactored to use `matchProviderForNsHost` helper.** Previously the dedup loop used a `host.includes(signalDomain)` substring heuristic derived from each rule's `signal` string — happened to work for UltraDNS (`.com`/`.net` both contain `ultradns`) but silently broke for NS1 (no shared substring between `ns1.com` and `nsone.net`). New helper delegates to the actual `DETECTION_RULES` regexes — mirrors the existing `matchProviderForSpfInclude` SSOT path, so detection and dedup use the same regex source instead of diverging via signal-string parsing. UltraDNS regression test stays green; the helper makes future multi-TLD provider additions trivial. (#269)

## [3.3.14] - 2026-05-28

### Fixed

- **`scan_domain`: `notApplicableCategories` and `categoryScores` reconciled via a single source of truth.** Pre-fix, scans could report a category in BOTH fields with contradictory values (e.g. `spf: 100` in `categoryScores` AND `spf` in `notApplicableCategories` for an anti-spoof-only domain). A new `isCategoryNonApplicable()` helper in `format-report.ts` is now the only place applicability is decided; both output fields derive from it. Invariant: every category in `notApplicableCategories` has `categoryScores[cat] === null`. (#267)
- **`scan_domain`: `web_only` / `non_mail` profiles correctly suppress mail-only categories.** Domains without MX are no longer penalised in `categoryScores` for missing DKIM / MTA-STS / BIMI / MX — those are marked N/A and excluded from the overall score formula. The legacy 'all-info findings → N/A' heuristic now also recognises positive 'record found / configured' signals, so a domain that publishes `v=spf1 -all` for anti-spoof correctly stays at `spf: 100, applicable` rather than getting suppressed to N/A. (#267)
- **`scan_domain`: maturity classifier now respects `scoringProfile`.** `computeMaturityStage()` accepts an optional `profile` parameter and routes `web_only` / `non_mail` domains through a new web-only ladder (Basic → Hardened → Defensive → Comprehensive) keyed off SSL / HSTS / DNSSEC / CAA / anti-spoof SPF+DMARC. Mail categories are intentionally excluded. The mail-enabled stage 4 gate is also tightened: `hardeningCount >= 2` AND at least one of {DNSSEC, MTA-STS, DANE} (the transport/integrity signals) is now required. CAA + DKIM-discovered alone no longer qualifies for "Hardened" — those are valuable signals but neither is transport encryption or DNS-integrity. (#267)
- **`check_dmarc`: DMARCbis `np=reject` / `np=quarantine` correctly credited.** When the modern non-existent-subdomain policy tag is present and set to a strict value, the "Subdomain policy weaker than parent policy" finding (raised for `sp=none`) is downgraded from HIGH (-25 score impact) to LOW (-5), because `np=` explicitly covers the non-existent-subdomain attack surface that `sp=none` otherwise leaves open. Result: domains running modern DMARCbis policies with intentional `sp=none` (e.g. registrar-style delegation patterns) score significantly higher than they did pre-fix; cross-domain ordering now correctly puts DMARCbis + strict alignment ahead of basic-DMARC-plus-reporting. Single-mechanism penalty system preserved (no parallel credit system). (#267)

### Changed

- **`StructuredScanResult.categoryScores` widened from `Record<string, number>` to `Record<string, number | null>`.** `null` is used for any category marked N/A. All known downstream consumers (`compare-domains.ts`, `analyze-drift.ts`, `batch-scan.ts`) already null-tolerant via `?? 0` — no consumer changes needed. Internal `ScanScore.categoryScores` shape unchanged.

## [3.3.13] - 2026-05-28

### Fixed

- **`map_supply_chain`: self-owned SPF wrapper subdomains no longer show as critical third-parties.** Confirmed recurring on a large payments brand (`pp._spf.<redacted>` + 4 `3ph*` siblings) and a SaaS billing platform (`spf1.<redacted>`, `greenhouse-outbound-mail.<redacted>`). When an SPF include's effective parent equals the scan domain, the rows collapse into a single `<domain> (self-hosted SPF)` entry. Genuine third-party includes preserved. (#265)
- **`map_supply_chain`: UltraDNS no longer double-counted across sibling TLDs.** `ultradns.com` + `ultradns.net` (Neustar's redundant TLDs) now collapse to one `UltraDNS (Neustar)` row, matching the existing AWS Route 53 multi-TLD treatment. (#265)
- **`map_supply_chain`: `security_tooling_exposed` findings deduplicated when a service has multiple TXT records.** Same pre-aggregation pattern as the v3.3.9 `stale_integration` GSC fix — xero.com's 2 OneTrust TXT records → 1 finding with count embedded. Closes #261. (#265)
- **`check_dkim`: probe list expanded from 13 → 25 selectors.** New `dkim-selectors.ts` catalog adds Proton (`protonmail`/`protonmail2`/`protonmail3` — fixes proton.me false-negative), Mandrill, MailerSend, SparkPost, Postmark variants, and others. Custom selectors still pass via the `--selector` arg. (#265)
- **`check_dkim`: score floor at 50 when probe finds no records.** Eliminates the contradictory `score: 75 + HIGH "No DKIM found"` output. (#265)
- **`check_dkim`: CNAME-to-SaaS attribution + finding re-framing.** New `dkim-saas-attribution.ts` recognises SendGrid / Mailgun / Postmark / Mailchimp / Amazon SES / HubSpot / Klaviyo / Zoho / Proton CNAME endpoints. When a selector CNAME-delegates to a known SaaS provider (e.g. stripe `s1` → `*.sendgrid.net`), findings are attributed via `delegatedTo` metadata and the "missing v=DKIM1" finding downgrades to `info` (RFC 6376 §3.6.1 default is widely tolerated; upstream provider responsibility). Substantive findings (e.g. 1024-bit RSA key) preserved at `medium` severity with reframed copy crediting the SaaS provider. (#265)
- **`check_mta_sts`: missing-records finding now branches on MX presence.** Domains with MX (PayPal, Stripe — Google Workspace MX) get medium severity + "accepts inbound email but has no MTA-STS / TLS-RPT configured" copy; non-mail domains (gov.uk) keep low severity + the existing "normal for domains that do not accept inbound email" copy. (#265)
- **`check_lookalikes`: severity calibration matrix per issue #264.** Pure `calibrateLookalikeSeverity()` function replaces the "has MX → HIGH" shortcut. New severity matrix: `mail-infra alone → MEDIUM` (was HIGH); HIGH reserved for `mail-infra + corroborating signal` (recent registration <90d, disposable MX provider, no web content). Enrichment phase adds per-candidate RDAP-age probe + disposable-MX-host list + lightweight HEAD probe (all fail-soft). Eliminates 12 false-HIGH findings on generic-word lookalikes like `cero.com`, `dero.com`, `ero.com` against xero.com. Closes #264. (#265)

## [3.3.12] - 2026-05-28

### Fixed

- **CDN detection: drop the Cloudflare header rule entirely.** v3.3.11's diagnostic instrumentation confirmed empirically what three prior tightening passes missed (cf-ray → cf-cache-status → server:cloudflare): **Cloudflare Workers' outbound `fetch()` rewrites the response `server` header to `cloudflare` on every outbound response**, not just for CF-fronted origins. Diagnostic data captured `server: cloudflare` (with `cf-ray ...-AKL` + `cf-cache-status: DYNAMIC`) on responses from google.com (origin: `server: gws`) and github.com (origin: `server: github.com`). Header-based CF detection is therefore fundamentally impossible from inside a Cloudflare Worker — there is no header CF cannot impersonate in transit. **Resolution**: drop the CF detection rule entirely. The vendor-specific rules above it (Imperva, Sucuri, Vercel, CloudFront, Akamai, Fastly) still work because they use origin-set headers CF cannot impersonate. True Cloudflare customers (cloudflare.com, sites behind CF CDN/WAF) now go undetected — false-negative is strictly better than the 100% false-positive rate the original code had. Future work documented inline: add CF detection via DNS A-record IP-range matching against Cloudflare's published edge ranges (see cloudflare.com/ips/) — that's a separate code path, not header inspection. Also removes the v3.3.11 `cdnDiagnostics` finding-metadata field, its purpose fulfilled. (#259)

## [3.3.11] - 2026-05-28

### Added

- **Diagnostic-only release.** `check_http_security` findings with `cdnProvider` metadata now also carry a `cdnDiagnostics` field exposing the raw `server` / `cf-ray` / `cf-cache-status` / `cf-mitigated` / `x-cdn` / `x-iinfo` / `via` / `x-amz-cf-id` header values the Worker observed. v3.3.10's gate-tightening did not move the live behavior — google.com / github.com / microsoft.com still attribute as Cloudflare despite direct curls showing `server: gws` / `server: github.com` / no `server` header. Need empirical evidence of what the Worker actually receives on outbound `fetch()` before iterating further. The field will be removed in the next release once the root cause is understood. (#257)

## [3.3.10] - 2026-05-28

### Fixed

- **CDN detection: drop `cf-cache-status` and `cf-mitigated` from the Cloudflare gate — `server: cloudflare` alone now.** Follow-up to v3.3.9: live verification of v3.3.9 against `google.com` STILL returned `cdnProvider: "Cloudflare"` despite the v3.3.9 tightening, because Cloudflare's Worker `fetch()` infrastructure stamps **`cf-cache-status`** (typically `DYNAMIC` or `BYPASS` for non-cached fetches) on outbound responses too — not just `cf-ray`. Direct curls of `google.com` / `www.google.com` confirm `server: gws` with no CF-prefix headers, so the live mis-attribution came from CF Worker egress, not from the origin. `server: cloudflare` is the only header the origin's CF zone reliably sets that doesn't get attached to transit responses (CF customers can't override it via Transform Rules); any domain truly fronted by CF will carry it, so dropping the two secondary signals loses no true positives. The drift class (each previous tightening missed a CF-injected header the regression tests didn't cover) is captured in 2 new tests: `cf-cache-status` alone → null; `cf-mitigated` alone → null. (#255)

## [3.3.9] - 2026-05-28

### Fixed

- **`scan_domain` no longer reports `cdnProvider: "Cloudflare"` for every scanned domain.** Root cause was much broader than the symptom that surfaced it: the CDN detector in `src/tools/check-http-security.ts` treated the presence of a `cf-ray` response header as proof of Cloudflare, but the scanner runs inside a Cloudflare Worker and **Cloudflare's edge stamps `cf-ray` onto every outbound `fetch()` response for tracing — including ones from origins behind Imperva, Akamai, AWS, Google Frontend, etc.** Confirmed by re-scanning anz.co.nz (Imperva), amazon.com (Akamai), and google.com (Google Frontend) — pre-fix, all three returned `"Cloudflare"`. Cloudflare detection now requires `server: cloudflare` OR `cf-cache-status` OR `cf-mitigated` (which CF only sets when CF is actually fronting the origin, not when the Worker fetches through it). Added Imperva (`x-cdn: Imperva` / `x-iinfo`) and Sucuri detection; reordered vendor-specific rules ahead of the (tightened) Cloudflare rule; no-match still returns `null` (no fallback default). 9 new regression tests including the `cf-ray`-alone-is-not-Cloudflare assertion. (#253)
- **`map_supply_chain` no longer lists ccTLD second-level registry suffixes (`co.nz`, `co.uk`, `com.au`, …) as DNS hosting providers.** Root cause: `parts.slice(-2).join('.')` parent-domain derivation in `src/tools/map-supply-chain.ts` works for `.com/.net/.io` and silently degrades across the public-suffix long tail — for `ns1.anz.co.nz` it returned `co.nz`, the registry suffix, which then surfaced as a "DNS hosting provider" row. Same bug-class family as v3.3.8's M365 dedup (#251) — string heuristics that don't handle the long tail. Added `PUBLIC_SUFFIX_SECOND_LEVEL` (~50 ccTLD-2LDs covering uk/nz/au/za/jp/in/kr/br/mx/sg) + exported `getEffectiveParentDomain(host)` helper; NS rows that resolve to the scan domain are now treated as self-hosted and dropped from the third-party dependency list. Doc-comment notes the long-term fix is the Public Suffix List but the runtime cost isn't justified here. (#253)
- **`map_supply_chain` now resolves `_spf.fireeyecloud.com` to `Trellix Email Security`** (formerly FireEye Email Security) via a new `DETECTION_RULES` entry in `src/tools/provider-guides.ts`. Same drift-class fix as the v3.3.8 M365 work — once a known SaaS surface gets added to `DETECTION_RULES`, the v3.3.8 `matchProviderForSpfInclude()` helper picks it up automatically (single source of truth, no parallel list). (#253)
- **`map_supply_chain` no longer emits N identical `stale_integration` findings when a single SaaS provider has multiple TXT verification records.** ANZ has 3 `google-site-verification=…` TXT records (one per web property); the signals array surfaced 3 identical findings before, one now with the count embedded in `detail` ("3 TXT verification records but no corresponding SPF include"). (#253)

## [3.3.8] - 2026-05-28

### Fixed

- **`map_supply_chain` no longer double-counts the same provider when discovered via both an SPF include and a TXT verification record.** Live evidence on `spark.co.nz`: `Microsoft 365` appeared once via `MS=…` TXT verification AND once as a raw `spf.protection.outlook.com` row. Root cause: the M365 rule in `DETECTION_RULES` declared a single static `signal: 'mx:mail.protection.outlook.com'`, but matched via its `spf` pattern when `mxHosts` was empty — the dedup loop's signal-substring check (`'spf.protection.outlook.com'.includes('mail.protection.outlook.com')`) was then false, so the include slipped through to the unrecognized-SPF path and surfaced as a second row. (Google Workspace avoided the bug by coincidence — `_spf.google.com` substring-contains `google.com`.) New helper `matchProviderForSpfInclude()` reuses `DETECTION_RULES`' `spf` patterns directly (single source of truth — no parallel list); SPF dedup now resolves each include via that helper and skips it when the resolved provider name is already represented. Regression test exercises the spark.co.nz pattern (SPF M365 include + `MS=…` TXT) and asserts a single Microsoft 365 dependency with both `spf` + `txt-verification` sources at `critical` trust level. (#251)

## [3.3.7] - 2026-05-28

### Changed

- **Dev-tooling-only:** removed an inert pre-commit regex layer that scanned for `.dev/blocked-patterns` (a file that never existed in the repo, so the gate was always a no-op). Real PII / secrets protection remains carried by Gitleaks, `scan-sensitive-surface.mjs`, and the `File hygiene check` CI gate. No worker / tool / schema change; deployed bundle is byte-identical to v3.3.6. (#234)

## [3.3.6] - 2026-05-27

### Fixed

- **Three more tool handlers no longer hit the 28s `TOOL_CALL_TIMEOUT_MS` guillotine.** Same bug class as the v3.3.5 `discover_brand_domains` fix: a tool handler called its orchestrator without threading `signal`/`deadlineMs`, so a slow sub-operation could run past the server-wide tool cap and `Promise.race` would reject the whole call — discarding every completed sub-result. Discovered by a defense-in-depth audit immediately after #236 landed. All three fixes follow the `brand_audit_single` pattern (`AbortSignal.timeout(24_000)` + `deadlineMs: Date.now() + 24_000`) and add a per-stage deadline guard in the orchestrator so partial results are preserved rather than thrown away. Regression tests use the established hang-on-abort stub.
  - `compare_domains` (HIGH severity — easiest to trigger publicly): sequential `scanDomain` loop over 2–5 domains, each capped at 15s internally — 2 uncached domains routinely chained past 28s and lost every completed scan. The orchestrator now checks the deadline before each scan iteration, marks the result `partial: true`, and surfaces un-scanned domains in `errors` with `'budget_exceeded'`. `scanFn` injection seam added (mirrors `batch_scan`'s pattern) for testability.
  - `rdap_lookup` (MEDIUM): server-controlled `Retry-After` headers (up to 15s) plus a 2-attempt loop plus a WHOIS fallback could chain past 28s on slow/rate-limited TLD RDAP servers. `parseRetryAfterMs` now clamps the sleep against remaining budget and returns 0 when budget is exhausted; the retry short-circuits without sleeping just to time out. The orchestrator already accepted `signal` — the handler just wasn't passing one. Also threads `deadlineMs` through `fetchRdapResponse` and `fetchWhoisRegistrar`.
  - `discover_subdomains` (LOW-MED): cold-cache fallback chained 3 × 10-second timeouts (certstream `enumerate` → certstream `sans` → crt.sh) for ~30s, losing any data the earlier stages already gathered. The orchestrator now checks the deadline before each stage; if a prior stage returned data, the result is returned with `partial: true` rather than continuing past the cap.

## [3.3.5] - 2026-05-27

### Fixed

- **`discover_brand_domains` no longer 28-second-times-out when the SAN/CT signal hangs.** The tool handler called `discoverBrandDomains()` without threading `signal`/`deadlineMs`, so `correlateSans`'s retry loop (~46s) was uncancelable and the recursive-SAN headroom guard never armed; a hung crt.sh lookup blew the 28s tool cap, which rejected the whole call and discarded the 6 fast signals' completed results. The handler now threads a 24-second sync budget as `deadlineMs` and `signal: AbortSignal.timeout(24000)` into the orchestrator, matching the `brand_audit_single` pattern. A hung SAN signal degrades to `partial`/`timeout`/`failed` and the pipeline returns the other signals' results before the 28s race fires. Regression test exercises a hanging-SAN stub + fast NS signal with a verified negative control (#236).

### Added

- **`identity_secops` MCP tool group — 4 M365/Identity SecOps read tools** (tier `protective`, NON_CHECK_RESULT). `query_signins`, `query_ual`, `get_ca_policies`, `assess_coverage`. Tool count 73 → 77. The tools are **thin proxies** to bv-web's internal M365 surface via a new `m365Proxy` service binding — bv-mcp holds no M365 credentials. **Fail-soft**: returns `{ unprovisioned: true }` when the binding is absent (mirrors the `reconBinding` operator-tool pattern); never throws. Write tools (`block_ip`/`revoke_sessions`/`deploy_alert_policy`) ship later with SP4's approval gate (#237).
- **`m365Proxy` service-binding wiring + auth.** Threads `BV_WEB` service binding + `BV_WEB_INTERNAL_KEY` through `ToolRuntimeOptions` → `proxy.ts` → bv-web internal endpoints. M365 tools now reach bv-web with `Bearer` auth + `keyHash` in body; paired with the bv-web tenantId-resolution work (#238).

## [3.3.4] - 2026-05-26

### Changed

- **`discover_brand_domains` is now a paid-tier tool — free/unauthenticated daily limit lowered from 1/day to 0/day.** The full brand-discovery surface (`discover_brand_domains` + the async `brand_audit_*` family) now requires an authenticated paid tier. `brand_audit_*` were already 0/day for free; this closes the last free-tier entry point into brand discovery. An audit test (`brand-audit-quota.audit.test.ts`) locks the whole family at 0/day so the gate can't silently re-open. No tool-count or input-schema change.

## [3.3.3] - 2026-05-26

### Changed

- Negotiate MCP `protocolVersion` in the `initialize` handler (supports `2025-06-18` + `2025-03-26`; defaults to `2025-06-18`, matching structuredContent/outputSchema). The server now echoes the client's requested version when supported, and otherwise (omitted, malformed, or unsupported) returns its latest, `2025-06-18`. Previously it unconditionally returned `2025-03-26`, which was behind the structuredContent/outputSchema features bv-mcp already ships (introduced in spec `2025-06-18`). No tool-count or input-schema change.

## [3.3.2] - 2026-05-26

### Changed

- Scan-included `check_*` tool descriptions reference `scan_domain` for selection steering. The emitted `tools/list` description of each of the 16 scan-included checks now ends with the factual suffix "Part of the scan*domain audit.", letting an LLM pick `scan_domain` for a full audit and an individual `check*\*`for a single control. Descriptive, not prescriptive — the suffix trips no phrase in the directory-review prescriptive-language audit. Applied at the`TOOLS` build (not per-tool), so it auto-covers any future scan-included tool. No tool-count or input-schema change.

## [3.3.1] - 2026-05-26

### Added

- **MCP `outputSchema` on CheckResult-returning tools.** Follow-up to 3.3.0 (which deferred this): the registry-driven `check_*`/recon tools — every tool whose `tools/call` `structuredContent` is a `CheckResult` (51 tools) — now declare a lenient `outputSchema` in `tools/list`, letting strict MCP clients validate the `structuredContent` added in 3.3.0. The schema pins only the always-present keys (`category`, `score`, `passed`, `findings`) and permits any extra properties (`checkStatus`, `partial`, `metadata`, finding metadata), so any real CheckResult validates. Special-case tools that return custom shapes (`scan_domain`, `batch_scan`, `compare_domains`, `compare_baseline`, `generate_*`, etc.) intentionally declare no `outputSchema`. Additive — no tool-count or input-schema change.

## [3.3.0] - 2026-05-26

### Added

- **MCP `structuredContent` on tool-call results.** Every tool that returns structured data now sets the MCP-standard `structuredContent` object on its `tools/call` result, giving all LLM/clients a reliable machine-readable channel. Arrays are wrapped as `{ results: [...] }` and scalars as `{ value: ... }` (MCP requires an object); `null`/`undefined` omits the field. Set independently of `format` — the legacy `<!-- STRUCTURED_RESULT … -->` comment in `content` is preserved for backward compatibility. Per-tool `outputSchema` declarations are intentionally out of scope (clients treat unschematized `structuredContent` as opaque JSON).

## [3.2.1] - 2026-05-26

### Removed

- **`check_package_trust`** tool entirely (74 → 73 tools). Removed `PackageTrustArgsSchema`, `callReconPackageCheck`, `PackageTrustResponseSchema`, and `PackageTrustResult` from all SSOT surfaces.

## [3.2.0] - 2026-05-26

### Added

- **bv-recon integration (operator-only).** 12 new MCP tools backed by a new fail-soft `BV_RECON` service binding (absent by default → tools return `unprovisioned`; public/free surface unchanged). Tool count 62 → 74.
  - Sync: `check_package_trust` (npm/PyPI supply-chain verdict), `check_realtime_threat_feed` (intel-gateway feed).
  - Dedup-by-enrichment (additive, fail-soft) of `cymru_asn`, `check_lookalikes`, `check_fast_flux` with bv-recon threat intel.
  - Async start/poll: `scan_buckets_start`/`_status`/`_findings`; `osint_investigate_domain_start`/`_infrastructure_start`/`_supply_chain_start` with shared `osint_investigation_status`/`_report`.
  - Tier-gated people-OSINT: `osint_investigate_username_start`/`_email_start` (owner/enterprise only, deny-by-default, governance audit).

### Fixed

- Corrected `brand_audit_get_report` indentation in `tool-definitions.ts` (resolved a tool-sync hook false positive).

## [3.1.1] - 2026-05-25

### Fixed

- **Scoring no longer fluctuates on transient check failures.** A check whose execution failed (`checkStatus` timeout/error — e.g. a cold-start HTTP fetch timeout) is now **excluded from the weighted score (renormalized) and surfaced as n/a** in `notApplicableCategories`, instead of being forced to `0` and dragging the overall score. Genuinely-missing controls (`missingControl`) still count. Eliminates the 0↔real score swing observed on cold-start scans (e.g. blackveilsecurity.com HTTP Security). (#213)

## [3.1.0] - 2026-05-25

### Changed

- **HTTP-security check attributes Cloudflare WAF interceptions served as HTTP 403.** Both JS challenges and access blocks (commonly served as 403) are now detected via `cf-ray`/`cf-mitigated` + body fingerprints and short-circuit with `checkStatus: 'error'` plus `wafEvent`/`wafKind` metadata, instead of falling into the generic "blocked by security appliance" path. Also fixes a `checkStatus` inconsistency between 200-served and 403-served challenges. No scoring change; wrapper-only (no `@blackveil/dns-checks` change). (#211)

## [3.0.0] - 2026-05-24

Major bump: removes the `brand_audit_watch` MCP tool (breaking tool-surface change). All deployed to production across PRs #197, #200, #201, #202, #203.

### Removed

- **BREAKING: `brand_audit_watch` MCP tool removed.** Replaced by three single-purpose tools — `list_brand_audit_watches` (read-only), `register_brand_audit_watch` (write), `delete_brand_audit_watch` (destructive) — so read and destructive operations live in separate tools per the Anthropic Directory review criteria. Clients calling `brand_audit_watch` must migrate. Behavior (owner-scoping, SSRF re-validation, 20-watch cap, per-tier quotas) is unchanged. Tool surface 60 → 62.

### Changed

- **Tool annotations carry a real `destructiveHint`** — `ToolDef` gained a `destructive?` flag; the previously hard-coded `destructiveHint: false` now reflects it. `delete_brand_audit_watch` advertises `destructiveHint: true`. New audit `test/audits/tool-annotations.audit.test.ts` locks the directory review criteria (title present, names ≤64, read/destructive split, no prescriptive/injection language in descriptions).
- **`scan_domain` description rewritten** to describe behavior factually instead of steering Claude ("Use this whenever…", "Start here…") — the latter is treated as prompt injection at directory review.
- **`tools/list` wire response is MCP-spec-shaped** — server-specific `group`/`tier`/`scanIncluded` fields moved under the spec-sanctioned `_meta` object instead of leaking as top-level tool fields.

### Fixed

- **`register_brand_audit_watch` validates the watched domain** at register time (`validateDomain`/`sanitizeDomain`), rejecting SSRF/blocklist-class domains before the DB write instead of storing a row that fails every cron cycle (#201, closes #198).
- **`check_dnssec_chain` no longer reports a false "broken chain at `.`"** — an empty root DNSKEY is a trust-anchor retrieval failure (the root is always signed), now surfaced as a non-high "Root trust anchor unverified" note (#200).
- **`check_dnssec_chain` no longer caches `unverified`-root results** (marked `partial`), so a transient empty self-heals on the next request instead of persisting as a stale false-negative (#202, #199).
- **DoH secondary-resolver confirmations are no longer edge-cached**, removing a vector for persisting a transient empty at the edge (#203, #199).
- **`discover_subdomains` distinguishes "CT source unavailable" from "no subdomains found"** — a crt.sh failure no longer reports a false-definitive empty (#200).

## [2.27.0] - 2026-05-23

### Added

- **Per-IP rate limit on `POST /oauth/register`** (#193) — DCR was publicly reachable (`ENABLE_OAUTH=true`) with no per-IP gate. 10 registrations/min, 30/hr per `cf-connecting-ip`; returns HTTP 429 + `retry-after` header (OAuth 2.1 convention — not MCP JSON-RPC `-32029`). KV fixed-window pattern mirrors `tokenRateExceeded` in `src/oauth/token.ts`. Legitimate first-time DCR usage is single-digit per IP per day, so 10/min absorbs retries without enabling enumeration. Resolves `TODO(phase-10): add per-IP rate limiting before public exposure`.

### Changed

- **Deleted 4 deprecated re-export shims** (#193) — `src/handlers/tool-schemas.ts`, `src/lib/context-profiles.ts`, `src/lib/scoring-engine.ts`, `src/lib/scoring-model.ts`. All callers now import directly from `@blackveil/dns-checks/scoring` or `src/schemas/tool-definitions`. `src/lib/scoring-config.ts` survives trimmed to only the project-local `parseScoringConfigCached` memoized wrapper. New audit `test/audits/deprecated-shim-absence.audit.test.ts` prevents reintroduction.
- **Drizzle-kit npm scripts wired to existing scoped tenant configs** (#193) — `drizzle:check`, `drizzle:generate`, and `:registry`/`:tenant` variants point at the existing `src/tenants/db/drizzle.{registry,tenant}.config.ts`. Resolves `TODO(tenant-d1-schemas)` comment. No root config added — would have collapsed two physically separate D1 databases.
- **Contributor docs updated to canonical package paths** (#193) — `CONTRIBUTING.md`, `CLAUDE.md`, `docs/scoring.md`, `.github/instructions/{tools,schemas}.instructions.md`, and `.github/copilot-instructions.md` all now point at `packages/dns-checks/src/scoring/{model,engine,config,profiles}.ts` post-shim deletion. Stops the next contributor being sent to files that don't exist.

### Internal

- `.playwright-mcp/` (ephemeral MCP tool capture dir) and `**/dist.bak/` (stale build snapshots) now gitignored to prevent recurrence.

## [2.26.0] - 2026-05-23

### Added

- **Paywall: `discovery_mode='tiered'` requires developer tier or higher** (#188). The brand-discovery surface (`discover_brand_domains`, `brand_audit_single`, `brand_audit_batch_start`) accepts `discovery_mode='tiered'`, which activates the private `BV_INFRA_GRAPH` / `BV_INTEL_GATEWAY` / `BV_ENTERPRISE` Tier 0/1/2 lookups. Pre-2.26 a free/agent caller could trigger that path at the per-tool quota limit. Now: `Error: Invalid discovery_mode: 'tiered' requires developer tier or higher`. No-op on BSL self-hosts where the bindings aren't provisioned.
- **Paywall: `depth='deep'` requires developer tier or higher** (#191). Same three tools. `depth='deep'` expands candidate seeding + enrichment fanout (~3× the per-call compute cost of `standard`). New error string: `Error: Invalid depth: 'deep' requires developer tier or higher`.
- **Audit test pinning `TIER_TOOL_DAILY_LIMITS` + `TIER_DAILY_LIMITS` + `TIER_CONCURRENT_LIMITS`** to the published pricing matrix (#190). Drift between pricing decisions and runtime config now fails CI rather than surfacing in customer tickets.
- **Audit test pinning deps-surface parity** between `brand_audit_single` (sync request path) and the queue consumer (#186, landed earlier). Catches "field declared on `BrandAuditPipelineDeps`, populated by env, but never threaded into the deps object actually passed to the pipeline" gaps — same class as the two real bugs fixed in this release.

### Fixed

- **`BV_CERTSTREAM` now threaded into the brand-audit queue consumer's pipeline deps** (#185). Pre-fix, queued audits silently fell back to direct `crt.sh` for the SAN signal while sync audits used the dedicated `BV_CERTSTREAM` service binding. Closed via `BrandAuditConsumerDeps.certstream` + `processBrandAuditMessage` forwarding into `singleDeps` + `src/index.ts` queue-consumer construction.
- **`BV_CERTSTREAM` → `brandAuditQueue` forwarding gap closed via the same pattern** (#186). The pipeline's registrar-complement fast→full deep_scan enqueue at `brand-audit-pipeline.ts:1061` only fires when `deps.brandAuditQueue` is present. Neither call site forwarded it, so the registrar-complement brand-audit view silently produced only the fast-stage payload and the deep_scan job never ran. Now wired in both `handlers/tools.ts` (sync path) and `queue/brand-audit-consumer.ts` (queue path).
- **Best-effort try/catch around `deps.brandAuditQueue.send()` in `runBrandAuditPipeline`** (#186). Previously dead code; activating it via #185+#186 meant a transient Cloudflare Queues `send()` blip would propagate out and flip the audit row to `failed` even though the fast-stage payload had already been persisted. Now mirrors the `pdfQueue.send()` best-effort pattern: log on failure, audit completes normally.
- **Registrar-complement deep_scan double-enqueue race on retry pass** (#186). The Phase 2b retry-enqueue (`!isRetry && deps.brandAuditQueue` at line 411) preserves the original message including the registrar-complement brand-audit view. The retry pass re-entered the registrar-complement branch with `force_refresh=true`, wrote the fast-stage payload again, and enqueued a second `deep_scan` message — producing a race where two `runDeepScanFromStepStore` workers contended on the full-stage payload (last-write-wins UPSERT, no MVCC). Closed by also gating the forwarding on `!isRetry` so retry passes inherit no `brandAuditQueue` and skip the inner registrar-complement enqueue.

### Changed

- Stale 2-arg-call invariant comment in `src/queue/brand-audit-consumer.ts` updated to reflect that any single binding-backed dep (not just tier closures) activates the 3-arg call form (#187).
- CLAUDE.md corrected: static `BV_API_KEY` resolves to `owner` tier (downgraded to `partner` if `OWNER_ALLOW_IPS` mismatches), not `agent`. `agent` daily quota corrected to 200/day (not 500). The earlier "Paid OAuth tiers" paragraph had drifted from the actual code at `src/lib/tier-auth.ts:246-253` (#189).
- One-line JSDoc on `TIER_TOOL_DAILY_LIMITS` explaining the intentional `partner.brand_audit_single = 200` < `enterprise.brand_audit_single = 500` inversion — the daily cap mirrors the monthly `BRAND_AUDIT_QUOTAS` budget so a customer can't burn their monthly allowance in one day (#192).

## [2.25.0] - 2026-05-22

### Added

- `view='registrar_complement'` mode (the registrar-complement brand-audit view) on `brand_audit_single` and `brand_audit_batch_start`, gated to OAuth `enterprise`/`owner` tier. Emits a structured registrar-complement payload (attached to summary finding metadata) with anchor identity, registrar portfolio, shadow-IT highlights, defensive-registration labels (via new per-candidate MX + HTTP enrichment), and a deferred per-apex deep-scan that fills posture + dangling-DNS findings.
- `brand_audit_status` exposes new `stage` values: `fast_ready`, `deep_ready` (via `findings[].metadata.stage`).
- `brand_audit_get_report` attaches the registrar-complement payload (full → fast fallback) to summary finding metadata.

### Internal

- `src/lib/registrar-portfolio.ts` — pure aggregator bucketing candidates by registrar family.
- `src/lib/brand-audit-registrar-enrichment.ts` — per-candidate DoH MX + safeFetch HTTP enrichment feeding `evaluateDefensiveRegistration`.
- `src/lib/brand-audit-registrar-builder.ts` — fast-stage registrar-complement payload builder.
- `src/lib/brand-audit-registrar-deepscan.ts` + `brand-audit-registrar-deepscan-job.ts` — queue-backed per-apex `scan_domain` + `discover_subdomains` orchestration; phase='deep_scan' messages on BRAND_AUDIT_QUEUE.
- `src/schemas/brand-audit-registrar.ts` — registrar-complement Zod schema (v1).
- `src/lib/registrar-identity.ts` — exported `classifyRegistrarFamily()` helper.
- `src/queue/brand-audit-consumer.ts` — deep_scan branch with error containment + ack-on-error.

## [2.24.0] - 2026-05-21

### Added

- **Daily SPF canary** (`src/lib/spf-canary.ts`, `src/scheduled.ts`) — probes a curated stable-SPF domain set during the daily cron and emits a webhook alert (with failing domains attached) when the null-rate breaches `ALERT_SPF_NULL_RATE_THRESHOLD` (default 15%). Outcome is always logged so silent runs are distinguishable from clean runs. A 189-domain pre-flight on the SPF lookup path found zero false-null SPFs — the canary exists as a tripwire for the next "elevated null SPF" dashboard observation.

### Changed

- **`scan_domain` free-tier daily limit raised 5 → 25** (`src/lib/config.ts`) — unauthenticated callers now get 25 scans per IP per day instead of 5. Quota headers (`x-quota-limit`) and `-32029` error messages updated accordingly.

### Fixed

- **Rate-limiter short-circuit on `Infinity` limits** (`src/lib/rate-limiter.ts`) — `checkToolDailyRateLimit` and `checkGlobalDailyLimit` now return early when `limit` is non-finite, before the `QuotaCoordinator` DO call. `JSON.stringify(Infinity)` yielded `"null"`, which hit the `validateQuotaPayload` finite-number guard and returned HTTP 400 on legitimate owner-tier requests. The `limit <= 0` carve-out (e.g. agent-tier brand-audit deny) is preserved.

### Tests

- `test/lib/spf-canary.spec.ts` — threshold breach, clean run, and DNS-error paths.
- `test/rate-limiter.spec.ts` — Infinity short-circuit, global-cap Infinity, `limit=0` security guard.
- `test/index.spec.ts`, `test/freemium-limits.spec.ts` — assertions realigned with the new `scan_domain` cap.

### Dependencies

- Patch bumps: `hono` 4.12.18 → 4.12.21, `marked` 18.0.3 → 18.0.4, `typescript-eslint` 8.59.3 → 8.59.4, Cloudflare devtools group (3 updates).

## [2.23.0] - 2026-05-21

### Added

- **Registrar family expansion for a multi-entity corporate registrar** — a corporate registrar's parent company, its corporate-domains and digital-brand-services subsidiaries, its global entity, and their regional subsidiaries (AU/CA/Malaysia) now collapse to a single registrar family in both `src/lib/registrar-identity.ts` (off-primary gate) and `src/lib/brand-classification.ts` (analyst reason string). Verified against regional-alpha.example.com, regional-beta.example.com, regional-gamma.example.com — previously false-positively flagged as shadowIt.
- **Defensive typosquat label** (`src/lib/brand-defensive-registration.ts`) — candidates within Damerau-Levenshtein 2 of the target with minimal operational infrastructure (no MX, parked-NS apex, or HTTP redirect to target) are annotated with `defensive: true` + `defensiveReason`. Surfaces in markdown and PDF rendering. Bucket assignment unchanged. Heuristic abstains in production until candidate MX + HTTP-redirect enrichment is wired through discovery (TODO marked).

### Fixed

- **Consumer-cap → reaper dead-zone** — audits whose worker hit the 5-min consumer cap previously sat in `running` until the 15-min cron reaper. Read-path piggyback on `brand_audit_status` and `brand_audit_get_report` now synthesises `failed` for running rows past a 7-min deadline (anchored on existing `created_at` column — no schema migration). Cron reaper threshold tightened from 15min → 10min as the safety net for non-polled audits.

### Tests

- `test/registrar-identity.test.ts` + `src/lib/brand-classification.test.ts` — registrar family normalisation and bucket-level integration assertions.
- `test/brand-defensive-registration.test.ts` — 22 unit cases (distance, parking NS detection, signal precedence).
- `test/brand-audit-{status,get-report}.integration.test.ts` — dead-zone closure (synthesised failed, persisted UPDATE, in-deadline negative, D1 write failure swallow).

## [2.22.0] - 2026-05-21

### Added

- **Brand-audit report sidecar v4** — `qaSchemaVersion: 4`, `relationshipSchemaVersion: 1`. Clean per-relationship buckets at the top level: `registrarSprawl` (Shadow IT), `vendorDependencies`, `ownedPortfolio`, `impersonationSurface`. Legacy `buckets` and `counts` preserved for backward compatibility.
- **Shadow IT semantics tightened** — Shadow IT now strictly means "owned brand domains on off-primary registrar infrastructure." Vendor dependencies route to `buckets.indeterminate` and never pollute `buckets.shadowIt`.
- `src/lib/sprawl-invariants.ts` — pure validator enforcing registrarSprawl item quality (≥2 signals, `combinedConfidence` ≥ 0.5, registrar + registrarSource + evidence required, `relationshipType: 'owned_off_primary_registrar'`). Wired into `runBrandAuditPipeline` to downgrade failing items to `indeterminate`.
- `.claude/hooks/block-force-push.sh` — replaces the bare-string PreToolUse hook that fired against any stdout containing the phrase "Force push blocked." The new script `jq`-extracts `tool_input.command` and matches anchored `git push --force*` patterns only.
- bv-whois: hardened lookup + resolver with additional registrar shape parsing; extended RDAP fallback TLD list.

### Tests

- `src/lib/sprawl-invariants.test.ts` — 36 cases per invariant + sweep over fixture sidecars.
- `test/audits/sidecar-bucket-separation.audit.test.ts` — vendorDependencies disjoint from `buckets.shadowIt`; `shadowIt` mirrors `registrarSprawl`.
- `test/audits/sidecar-registrar-labels.audit.test.ts` — no "Unknown registrar" strings; `lookup_failed` only as a numeric counter.
- `test/contracts/brand-report-sidecar-v3.contract.test.ts` → `…-v4.contract.test.ts` — renamed; asserts `qaSchemaVersion === 4`, `relationshipSchemaVersion === 1`, drift guard against ambiguous top-level `schemaVersion`.
- `test/audits/pretooluse-hook-scope.node.test.ts` — 13 cases pinning the hook to command-string matching only.
- `test/audits/private-config-injection.node.test.ts` — ensures `inject-private-config.cjs` preserves public service bindings not overridden by the private overlay.

## [2.21.5] - 2026-05-20

### Changed

- **Brand discovery (BlackVeil production only)**: BlackVeil's hosted runtime at `dns-mcp.blackveilsecurity.com` now defaults `discover_brand_domains` / `brand_audit_*` to `discovery_mode: 'tiered'` when the caller omits the argument. The flip is gated entirely on the env var `BRAND_AUDIT_DISCOVERY_MODE_DEFAULT="tiered"` set in BlackVeil's private deploy overlay (`.dev/wrangler.deploy.jsonc`); the public Zod schema default in `src/schemas/tool-args.ts` stays `'classic'` permanently. **BSL boundary**: anyone building this repo from `main` continues to get classic mode out of the box and does not need the proprietary cross-Worker bindings (`BV_INFRA_GRAPH`, `BV_INTEL_GATEWAY`, `BV_ENTERPRISE`) that tiered mode relies on. An explicit caller-supplied `discovery_mode` always wins over the env default.
- Added the explicit `authoritative_dns_infra` scoring profile, which weights authoritative DNS infrastructure, DNSSEC, NS, and zone-hygiene evidence while treating ordinary mail/web controls as non-scoring noise.
- Disabled the paid `MadaBurns/blackveil-dns-action` CI workflow by renaming it to `.github/workflows/dns-security.yml.disabled`; active CI/CD now rejects that paid action path by audit.

### Added

- `BrandAuditPipelineOptions.env` — narrow runtime-env shim read by `runBrandAuditPipeline` so the BlackVeil-production env var can flip the default without breaking the schema contract for self-hosters.
- `ToolRuntimeOptions.discoveryModeDefault` and `BrandAuditConsumerDeps.discoveryModeDefault` — runtime-only plumbing from the queue/HTTP dispatch sites in `src/index.ts` through `src/mcp/{execute,dispatch}.ts`, `src/handlers/tools.ts`, and `src/queue/brand-audit-consumer.ts` into the pipeline.
- README section "Brand-discovery modes" describing the `classic` (BSL self-host default) vs `tiered` (operator-deploy only) split and the deployment story.
- CLAUDE.md operator-deploy-only binding rows for `BV_INFRA_GRAPH`, `BV_INTEL_GATEWAY`, `BV_ENTERPRISE`, and the `BRAND_AUDIT_DISCOVERY_MODE_DEFAULT` env var.
- `check_authoritative_dns_infra` and `check_root_server_set`, bringing the MCP tool surface to 59 tools and adding authoritative DNS infrastructure as the 18th scoring category.
- `BV_INFRA_PROBE` service-binding support plus an infra-probe worker skeleton for raw authoritative DNS, root-server, BGP/RPKI, and vantage-point evidence.
- Root-hint baseline evidence for worker-only deployments, so root-server checks return structured partial evidence even without live infra probing.
- Remediation/explanation content and attack-path integration for authoritative DNS route hijack, recursion exposure, and zone-transfer risk signals.

### Tests

- 5 new vitest cases in `test/brand-audit-pipeline.test.ts` pinning the env-override semantics: (1) tiered when env says tiered + caller omits; (2) caller wins over env; (3) unset env → undefined (BSL default path); (4) any env value other than the literal `"tiered"` is ignored; (5) env-defaulted tiered runs stamp `discoveryMode: 'tiered'` on the summary finding identically to explicit-tiered runs.
- Added authoritative DNS infra coverage, registration, scoring, Wrangler-binding, and root-server-set tests.
- Added README/docs drift audits for the 59-tool authoritative DNS infrastructure surface.
- Added an active-workflow audit preventing paid DNS scan actions from running in CI/CD.

### Fixed

- Filtered benign `workerd/api/web-socket.c++:828: disconnected: WebSocket peer disconnected` teardown noise from Vitest output.

## [2.21.4] - 2026-05-17

### Security

- Removed tracked internal tenant and commercial planning documents from the public repository.
- Scrubbed customer-placeholder references from docs, comments, and chaos output.
- Tightened gitleaks coverage for customer-name placeholders while allowing timestamp-shaped SQL seed values.

### Changed

- Restricted the root npm package publish surface to `dist`, `LICENSE`, and `README.md` so npm releases do not include repo internals, tests, scripts, workflows, docs, or build caches.

### Tests

- Added an npm publish-surface audit that fails if the root package allowlist exposes internal repo paths.

## [2.21.3] - 2026-05-17

### Fixed

- Restored production customer OAuth consent routing by deploying `BV_WEB_OAUTH_CONSENT_URL` for `/oauth/authorize` while keeping legacy owner-key browser consent disabled.
- Added production redirect probing so `/oauth/authorize` must redirect to the bv-web customer consent URL with OAuth parameters preserved instead of returning `503 OAuth customer login is not configured`.

### Changed

- Deploy and release workflows now verify OAuth smoke health and customer-consent redirect behavior after Worker deployment.
- Production OAuth runbook now documents the customer redirect probe and required secrets.

### Tests

- Added an audit test for production OAuth Worker vars, bv-web service binding, secret hygiene, and deploy/release verification coverage.
- Added Python unit tests for `scripts/oauth/prod-probe.py --mode=redirect`.

## [2.21.2] - 2026-05-16

### Changed

- Release hardening only: no public API, runtime tool behavior, bindings, or schema changes.
- Bumped `@blackveil/dns-checks` workspace metadata to `1.1.3` so the tag-driven release workflow can publish both npm packages without colliding with the already-published `1.1.2` workspace package.

### Tests

- Added `test/chaos/varied-domain-all-tools.chaos.test.ts`, a deterministic offline chaos matrix that drives every registered MCP tool through `handleToolsCall` across varied domain fixtures and asserts `scan_domain` still covers every `scanIncluded` tool category.
- Tightened two existing test fixtures so release lint/typecheck stays clean under the current toolchain.

## [2.21.1] - 2026-05-15

### Completed — Phase 4 follow-up: watch diff + webhook delivery

v2.21.0 shipped the cron enqueue half of the watch loop and the webhook payload contract, but left the diff-and-deliver half as a follow-up. v2.21.1 closes that gap — when a watch-originated audit completes, the consumer now computes the classification fingerprint, compares it to the watch's `last_classification_hash`, and (when shifted + a `webhook_url` is configured) POSTs the diff payload via `safeFetch`.

### Added

- **`src/lib/brand-audit-classification-diff.ts`** — pure helpers: `computeClassificationHash(result) → string` (SHA-256 hex of sorted (domain, bucket) tuples; order-independent, summary-row-independent) and `computeDiff(previous, current) → { added, removed, modified }`. Both Worker-runtime-safe, no I/O.
- **`BrandAuditQueueMessageSchema`** gains optional `watchId` + `ownerId` fields — already produced by the v2.21.0 cron handler; v2.21.1 makes the consumer parse and consume them.
- **`BrandAuditConsumerDeps.deliverWebhook`** — injectable webhook deliverer (production default: `safeFetch`-wrapped POST returning `boolean`). Lets the consumer remain offline-testable.
- **Webhook delivery wiring in `processBrandAuditMessage`** — after a watch-originated target completes:
  1. Look up the watch row (defense in depth: confirm `message.ownerId === watch.owner_id`)
  2. Compute the new classification hash
  3. If hash matches `last_classification_hash`, no-op
  4. Otherwise persist the new hash **before** any delivery attempt (idempotency: redelivery of the same completed message can't re-fire)
  5. If `webhook_url` is set, fetch the prior CheckResult to compute the actual diff, then POST the `BrandAuditWatchWebhookPayloadSchema`-shaped payload
- **`src/schemas/brand-audit-watch-webhook.ts`** now exports the `BrandAuditBucket` type alongside the existing schema, so the diff module can reference it cleanly.

### Tests

- `test/brand-audit-classification-diff.test.ts` — 10 unit tests covering hash determinism (order-independence, summary-row ignoring) and diff branches (added/removed/modified, all-three-mix, empty-diff).
- `test/chaos/brand-audit-webhook-delivery.chaos.test.ts` — 6 chaos invariants:
  - Webhook 500 → audit completion is unaffected (target still completes)
  - Hash persisted **before** delivery → idempotent under redelivery
  - No `webhook_url` → drift detected, hash persisted, no fetch attempted
  - Cross-owner spoof (`message.ownerId != watch.owner_id`) → no hash update, no fetch
  - Same classification (no drift) → no fetch, no hash update
  - Delivery throws → audit still completes cleanly (fail-soft)

### Changed

- No new tools. No new bindings. No new schema migrations. Purely wiring + tests on top of v2.21.0.
- No tool-count cascade — tool surface stays at 57.

### Operator action required (deploy)

- None. Watches registered against v2.21.0 will start receiving webhooks on the next cron-driven drift after deploying v2.21.1.

### Known follow-ups (v2.21.3+)

- **Wrong-baseline diff under ad-hoc activity**: the prior-result lookup picks the most recent completed audit by this owner for this target — not the previous _watch tick's_ audit. If the same owner runs `brand_audit_single('apple.com')` ad-hoc between two watch ticks, that ad-hoc result becomes the "prior" baseline. Diff is then computed against the wrong audit and can mislead. Fix: add `last_audit_id` to `brand_audit_watches` + look up by exact audit_id.
- **No HMAC on webhook payloads**: receiver can't verify a delivery came from Blackveil. Standard practice is `X-Blackveil-Signature: hmac-sha256(secret, body)`. Same gap exists on the legacy `ALERT_WEBHOOK_URL`, so it's not a regression. Bundle both with the wrong-baseline fix.

## [2.21.0] - 2026-05-15

### Added — Brand audit Phase 4: scheduled monitoring + monthly quota enforcement

- **`brand_audit_watch` MCP tool** — register / list / delete recurring brand-audit watches. Single tool with an `action` discriminator. Owner-scoped (cross-owner deletes surface as `notFound`, never `accessDenied`). Per-principal cap of 20 active watches. Webhook URL re-validated via `validateOutboundUrl` at both register and delivery time (SSRF defense).
- **`brand_audit_watches` D1 table** (`src/lib/db/brand-audit-schema.ts`) — id, owner_id, domain, interval (daily/weekly/monthly), webhook_url, last_run_at, last_classification_hash, active, created_at. Indexed on `(owner_id, created_at)` and `(active, last_run_at)`.
- **`handleBrandAuditWatches`** (`src/scheduled.ts`) — cron handler that enumerates active watches whose `last_run_at` is older than their interval, enqueues a fresh `brand_audit_batch_start` per due watch, bumps `last_run_at`. Bounded per-tick by `MAX_WATCHES_PER_TICK = 100`. Fails soft on D1 errors (logged + skipped, doesn't crash the cron tick). Wired into the existing `*/15 * * * *` cron in `src/index.ts`.
- **`src/schemas/brand-audit-watch-webhook.ts`** — published Zod schema for the diff webhook payload (`{ schemaVersion, watchId, auditId, target, interval, detectedAt, previousHash, currentHash, changes: { added, removed, modified } }`). Locked here so downstream consumers (customer receivers, bv-web alert UI) have a wire-format contract that requires a `schemaVersion` bump to change.

### Changed — Monthly brand-audit quota enforcement (carryover from Phase 1)

- **`enforceBrandAuditQuota` is now actually called at runtime.** The helper + `BRAND_AUDIT_QUOTAS` constant shipped in v2.18.0 as a Phase-1 building block; v2.19.0 documented it as a deferred wiring task. v2.21.0 closes that gap: the dispatcher constructs a closure binding `principalId + authTier + rateLimitKv` and passes it as the `enforceQuota` dep into `brand_audit_single` and `brand_audit_batch_start`. The daily caps via `TIER_TOOL_DAILY_LIMITS` continue as a first-line check; the monthly UTC-window cap (`BRAND_AUDIT_QUOTAS`) now applies on top — free/agent=0, developer=50/mo, partner=200/mo, enterprise=500/mo, owner=unlimited.

### Tests

- `test/brand-audit-watch.integration.test.ts` — 7 unit tests (register happy path, SSRF webhook rejection, no-webhook register, watch-limit cap, list, delete, cross-owner notFound).
- `test/scheduled/brand-audit-cron.spec.ts` — 5 cron-handler tests (missing DB no-op, due watches enqueued, watch cap is bounded, missing queue fails soft, D1 enumeration failure fails soft).
- `test/contracts/brand-audit-watch-webhook.contract.test.ts` — 7 contract tests covering required fields, `schemaVersion` lock, hash format validation, bucket enum, required collections.
- `test/audits/brand-audit-watch-webhook.audit.test.ts` — 3 audit tests asserting the schema covers every documented field.
- Tool-count assertion cascade 56 → 57 across `test/{tool-metadata,tool-schemas,handlers-tools,index,schemas/tool-args,schemas/tool-definitions}.spec.ts`; `NON_SCAN_TOOL_NAMES` gets the new `brand_audit_watch` entry.

### Operator action required (deploy)

- **Schema apply**: `wrangler d1 execute brand-audit-v1 --remote --command "<paste brand_audit_watches CREATE TABLE>"` (full SQL inline in `docs/provisioning/brand-audit-bindings.md`).
- **No new bindings**: watches reuse `BRAND_AUDIT_DB` + `BRAND_AUDIT_QUEUE` from v2.19.0. The existing `*/15 * * * *` cron in `wrangler.jsonc` already covers the new handler.
- **Quota visibility**: the monthly enforcement now actually meters. Customers on `developer` who burned 50 audits in one day will be blocked for the remainder of the calendar month (UTC reset). Communicate the change before flipping.

## [2.20.0] - 2026-05-15

### Added — Brand audit Phase 3: PDF rendering via BV_BROWSER_RENDERER + R2

- **`src/lib/brand-audit-html-template.ts`** — pure, Worker-runtime-safe HTML template extracted from `scripts/brand-audit-brand-audit.spec.ts`. Single function `renderBrandAuditHtml(input) → string`. Same input always produces same output (no Date.now, no random IDs — date is an injected parameter so tests can lock it). XML-escapes every user-controlled interpolation (defense against unescaped script/CSS in registrar/domain strings). Dark Blackveil palette + Google Fonts, mirroring the existing report styling.
- **`src/lib/brand-audit-pdf.ts`** — `renderBrandAuditPdf(result, target, options)` wraps the template + posts to `BV_BROWSER_RENDERER` service binding (`POST /pdf`, JSON body `{ html }`, returns PDF bytes). Throws `browser_renderer_failed: <status>` on non-2xx so the consumer can map cleanly to a retry verdict.
- **`src/lib/r2-signed-url.ts`** — `generateR2SignedUrl(bucket, key, ttlSeconds=604800)` mints time-limited signed URLs via the R2 binding's `createSignedUrl`. 7-day default. Path-traversal guard rejects empty / oversize / `..`-containing / leading-`/` keys before signing.
- **`src/queue/brand-audit-pdf-consumer.ts`** — separate Cloudflare Queue consumer (`brand-audit-pdf-queue`, `max_batch_size=1` since Browser Rendering is single-request). For each `{ auditId, target, format }` message: idempotency check (skip if `pdf_r2_key` already set), reads `result_json` from D1, renders PDF, writes R2 at `audits/{auditId}/{target}.pdf`, updates `brand_audit_targets.pdf_r2_key`. Transient renderer/R2 failures → retry. Decoupled from the primary brand-audit-queue so audit `completed` doesn't wait for PDF render.
- **`brand-audit-consumer` fanout** — on per-target completion AND `format ∈ {markdown, both}` AND `BRAND_AUDIT_PDF_QUEUE` bound, sends a follow-up `{ auditId, target, format }` to the PDF queue. Best-effort: a send failure is swallowed (PDF is enrichment, not the durability boundary).
- **`brand_audit_get_report` PDF URL surface** — when `target.pdf_r2_key` is set AND `BRAND_REPORTS` R2 binding is wired, the response summary now carries `pdfUrl: string` (7-day signed). When the target is complete but PDF still pending, surfaces `pdfPending: true`. When `format=json` (no PDF requested), `pdfPending: true` indefinitely — clients shouldn't poll for a PDF that won't be rendered. CHANGELOG note: the per-target contract schema gained `pdfUrl: string | null` and `pdfPending: boolean`.
- **`src/index.ts` queue dispatch** — third route added for `batch.queue === 'brand-audit-pdf-queue'`. Routes to `handleBrandAuditPdfQueue` with `BRAND_AUDIT_DB`, `BRAND_REPORTS`, `BV_BROWSER_RENDERER` deps. Missing bindings → ack-all (no hot loop) until operator provisions per the runbook.
- **`docs/provisioning/brand-audit-bindings.md`** — extended with the new PDF queue + R2 + `BV_BROWSER_RENDERER` service binding declarations.

### Changed

- **`ToolRuntimeOptions`** extended with `brandReportsR2?: R2Bucket` and `browserRenderer?: Fetcher` for downstream wiring.
- **`brand_audit_get_report` per-target response contract** — added `pdfUrl: string | null` and `pdfPending: boolean` (locked in `test/contracts/brand-audit-status.contract.test.ts`).

### Operator action required (deploy)

- **New resources**: `wrangler queues create brand-audit-pdf-queue`. R2 bucket `bv-brand-reports` was declared in v2.19.0 ops doc but only Phase 3 actually writes to it — provision it now if you haven't.
- **`BV_BROWSER_RENDERER` service binding**: the `bv-browser-renderer` Worker must already be deployed in the account. Wire it in `.dev/wrangler.deploy.jsonc` per the updated provisioning doc.
- **Until provisioned**: PDF rendering is a no-op — the primary brand-audit flow still works, but `pdfUrl` will be `null` and `pdfPending` will read `true` after completion. No 500s, no hot loops.

## [2.19.0] - 2026-05-15

### Added — Brand audit Phase 2: async batch via queue + D1 state

- **`brand_audit_batch_start` MCP tool** — async producer for up to 50 targets per call. Validates + deduplicates the domain list, writes the parent `brand_audits` row to D1, enqueues one `{ auditId, target, format, min_confidence? }` message per target to `BRAND_AUDIT_QUEUE`. Returns `{ auditId, queuedAt, targetCount, etaSeconds, format, targets }` immediately so the caller can poll instead of holding a multi-minute connection open. **Quota model in v2.19.0 is daily** via `TIER_TOOL_DAILY_LIMITS` (developer=50/day, partner=200/day, enterprise=500/day; free/agent=0). The `BRAND_AUDIT_QUOTAS` constant + `enforceBrandAuditQuota` helper (shipped in v2.18.0 as a Phase-1 building block) describe a monthly window and remain a Phase 4 follow-up — the orchestrator accepts an injectable `enforceQuota` dep already, but the dispatcher wires only the daily gate today.
- **`brand_audit_status` MCP tool** — read-only D1 lookup that returns audit-level status, progress (`'N/M'`), and per-target statuses. Owner-scoped (someone else's auditId surfaces as `notFound`, never `accessDenied` — ID-enumeration defense). 10s cache to absorb tight polling loops without lying about progress.
- **`brand_audit_get_report` MCP tool** — fetches the result JSON for a completed audit. With `target` set, returns the per-target `CheckResult`; without, returns the audit-level aggregate. Returns `notReady` when polling against an in-flight audit. 60s cache. Phase 3 will add R2 signed-URL PDF retrieval; this v2.19.0 version returns inline JSON only.
- **`src/queue/brand-audit-consumer.ts`** — Cloudflare Queue consumer. For each `{ auditId, target }` message: idempotency check (SELECT status FROM brand_audit_targets — duplicate delivery of a completed/failed target acks without re-running brandAuditSingle, preserving budget under at-least-once delivery), status flip → `'running'`, run `brandAuditSingle`, persist result_json + final status, atomic counter tick. Marks audit `completed` when `completed_targets === total_targets`. Per-message timeout `BRAND_AUDIT_MESSAGE_TIMEOUT_MS = 300_000` (5 min, distinct from the scan-queue's 20s). Wire-format validated by Zod (`BrandAuditQueueMessageSchema`) as defense in depth.
- **D1 schema** (`src/lib/db/brand-audit-schema.ts`) — two tables: `brand_audits` (parent, status state-machine, total/completed counters, format, aggregate `results_json`) + `brand_audit_targets` (children, composite PK on `audit_id+target`, per-target `result_json` + `pdf_r2_key` for Phase 3). Index on `(owner_id, created_at)` for owner audit-list queries.
- **`docs/provisioning/brand-audit-bindings.md`** — operator runbook for one-time provisioning: `wrangler d1 create brand-audit-v1`, `wrangler queues create brand-audit-queue`, schema apply via `wrangler d1 execute --file=-`, plus the `.dev/wrangler.deploy.jsonc` snippet (private binding declarations).
- **Per-tier daily overrides** for the three new tools in `TIER_TOOL_DAILY_LIMITS` matching `BRAND_AUDIT_QUOTAS` (free/agent=0, developer=50 batch + 5000 polls, partner=200/10000, enterprise=500/25000). Free/agent blocked by `FREE_TOOL_DAILY_LIMITS.brand_audit_{*}=0`.
- **Chaos test** (`test/chaos/brand-audit-consumer.chaos.test.ts`) — locks the idempotency invariant: a duplicate delivery of a terminal-state target row must ack without re-running brandAuditSingle and without mutating D1.
- **Contract test** (`test/contracts/brand-audit-status.contract.test.ts`) — Zod-validated response shapes for batch-start, status, and get-report (target + aggregate modes).

### Changed

- **`brand_audit_single` candidate-fanout cap** (`src/tools/brand-audit-single.ts`) — applies the 5-line defensive cap flagged in the v2.18.0 security audit. Discovery output is sliced to `MAX_CANDIDATES_PER_AUDIT = 200`; the summary now carries `{ truncated: boolean, truncatedAt: number, discoveredTotal: number }` so callers can detect a capped audit. Bounds outbound RDAP fanout regardless of how wide discovery's SAN/NS coverage grows.
- **Queue dispatch** (`src/index.ts`) — the Worker's `queue:` handler now routes by `batch.queue` between `bv-scanner-queue` (tenant scans) and `brand-audit-queue` (Phase 2). Existing scanner-queue path unchanged. Switched the existing `console.log` to structured `logEvent` per project logging convention.
- **`ToolRuntimeOptions`** (`src/handlers/tools.ts`) — plumbing-only: added `brandAuditDb?: D1Database`, `brandAuditQueue?: BrandAuditQueueProducer`, `rateLimitKv?: KVNamespace`, `principalId?: string` for the three new tools.

### Operator action required (deploy)

- Provision `brand-audit-v1` D1, `brand-audit-queue` queue, and `bv-brand-reports` R2 bucket per `docs/provisioning/brand-audit-bindings.md`. Apply the schema (SQL inlined in the doc). Add the binding declarations to `.dev/wrangler.deploy.jsonc`. Then `npm run deploy:prod`. **Until these are provisioned, the three new tools return a `{ unprovisioned: true }` error finding rather than 500-ing**, so the surface is safe to ship before infrastructure is in place.

## [2.18.0] - 2026-05-15

### Added

- **`brand_audit_single` MCP tool** — synchronous one-target brand-portfolio audit. Composes `discoverBrandDomains` (all 8 signals) → parallel `checkRdapLookup` (concurrency=10) → `classifyCandidate` and emits a `CheckResult` with one finding per candidate plus a summary. Candidates land in one of four buckets (`consolidated` / `shadowIt` / `indeterminate` / `impersonation`) with severity mapped accordingly (info / medium / low / high). Cached 1h. Phase 1 of the brand-audit MCP suite — the sync sibling of the future async `brand_audit_batch_start` queue path. Findings emit under the existing `brand_discovery` CheckCategory (no scoring-union expansion) — the bucket lives in `metadata.bucket`, so production scan_domain scores are unchanged.
- **`src/lib/brand-audit-quota.ts`** — per-tier monthly target quotas (`BRAND_AUDIT_QUOTAS`) — Phase 1 building block. Free/agent=0, developer=50, partner=200, enterprise=500, owner=unlimited. Counter aligned to UTC calendar month, stored on `RATE_LIMIT` KV with `brand_audit:` prefix; fail-open on KV errors. Runtime enforcement is split: the existing per-tool daily quota system (`FREE_TOOL_DAILY_LIMITS.brand_audit_single = 0`, `TIER_TOOL_DAILY_LIMITS.agent.brand_audit_single = 0`) gates free + agent immediately; the full monthly enforcement helper (`enforceBrandAuditQuota`) wires into the dispatcher in Phase 2 alongside the async batch path.
- **`src/lib/brand-audit-markdown.ts`** — compact Markdown formatter for `brand_audit_single` results, mirroring the `format-report` pattern (sanitized output, bucket-grouped sections, quota / missingControl branches).

### Changed

- **`src/lib/brand-classification.ts`** — moved from `scripts/lib/brand-classification.ts` (and `.test.ts`) into production source so `brand_audit_single` can compose it. 32 existing classifier tests remained green throughout the move. The `scripts/brand-audit-brand-audit.spec.ts` import path updated to `../src/lib/brand-classification`.

## [2.17.0] - 2026-05-15

### Added

- **Four new brand-discovery signals** for `discover_brand_domains`: `http_redirect`, `mx_overlap`, `spf_include`, `cname_alignment`. Targets the defensive-portfolio gap that SAN/NS/DKIM/DMARC don't see for tier-1 brands — when amazon/microsoft/nike's alt-TLD assets don't share certs/NS/DKIM/DMARC with the seed, these signals catch them via operational DNS/HTTP behavior instead. `http_redirect` follows up to 3 HTTP redirects from `https://<candidate>/` and consolidates when the chain terminates at the seed's apex or a subdomain (default conf 0.95, near-deterministic). `mx_overlap` compares MX RRsets, with shared-SaaS multi-tenant downgrade and tenant-prefix matching (default conf 0.7, bumped to 0.9 on full candidate-side alignment under seed apex). `spf_include` walks the SPF include graph (RFC 7208 §4.6.4 10-lookup cap) and consolidates when any include is seed-rooted (default conf 0.85). `cname_alignment` walks CNAME chains up to 5 hops and consolidates when the chain terminates at the seed apex (conf 0.9) or a known CDN edge alias like `<seed>.akadns.net` / `<seed>.edgesuite.net` (conf 0.6). All four detectors are pure modules in `src/tenants/discovery/` with the `Detector(seed, { candidateDomains, ... }) → { coOwnedDomains, queryStatus }` shape. 33 new unit tests.
- **Brand-classification module** (`scripts/lib/brand-classification.ts`): pure classifier extracted from inline spec logic. 8 ordered rules — subdomain check first; registrant-organization match (new Rule 1.5); strong infra signal (`san`/`ns`/`dkim_key_reuse`); high-confidence `dmarc_rua`; matching registrar family + ≥2 corroborating signals; redacted/notfound source → indeterminate; high-confidence non-infra signal → shadowIt; medium-confidence → indeterminate; low-confidence → impersonation. 32 unit tests covering each rule + edge cases.
- **4th `indeterminate` bucket** in `brand-audit-brand-audit.spec.ts` output JSON + PDF template. Routes candidates whose registrar source is `redacted` (DENIC `.de`, etc.) or `notfound` separately from shadowIt/impersonation so genuine "can't determine" cases aren't mis-classified.
- **Expanded ccTLD coverage**: `brand-audit-brand-audit.spec.ts` `TLDS` list grew 15 → 40 entries (added `.jp`, `.kr`, `.cn`, `.tw`, `.in`, `.au`, `.nz`, `.za`, `.br`, `.mx`, `.cl`, `.ar`, `.es`, `.it`, `.nl`, `.be`, `.ch`, `.at`, `.pl`, `.cz`, `.se`, `.no`, `.dk`, `.fi`, `.ie`, `.ru`, `.tr`). Tier-1 brand defensive portfolios are global; the prior 15-TLD list silently dropped half their assets from caller-asserted candidate pools.

### Changed

- `brand-audit-brand-audit.spec.ts` now opts into all 8 discovery signals (4 existing + 4 new).
- Registrar lookup threads `registrant` organization from RDAP `entities[].vcardArray` through to the classifier; Rule 1.5 (registrant match) consolidates candidates whose registrant normalizes to the same string as the seed's, regardless of registrar family. Matters because MarkMonitor / BrandAudit / Com Laude manage many brands — registrar family is too coarse, but the registrant column distinguishes Apple Inc. from Google LLC.
- `brand-audit-brand-audit.spec.ts` `INFRASTRUCTURE_DOMAINS` inline Set deleted; spec now imports `isInfrastructureProvider` from `src/tenants/discovery/infrastructure-providers.ts` (50+ vendors vs the stale 28-entry inline list).
- Registrar lookups parallelized inside each target (concurrency=10) — the WHOIS fallback's per-candidate TCP/43 round-trips were turning every tier-1 target into a ~13 min run; concurrency brings each target back under 2 min.

### Fixed

- `lookupRegistrar` in `brand-audit-brand-audit.spec.ts` was reading `registrar` from one finding and `registrarSource` from a different finding (whichever came first). When RDAP returned empty registrar AND WHOIS subsequently filled in `redacted`, source would be picked from the RDAP finding (`unknown`) instead of the WHOIS finding (`redacted`) — silently breaking the indeterminate-bucket rule. Fixed to read both fields from the same finding (preferring the one with a populated registrar; falling back to the last source-carrying finding).
- Subdomain check now runs first in the classifier — was previously after the registrar-family check, so a subdomain of the target with a coincidental registrar-family match was bucketed as consolidated but lost the `'Organizational Subdomain'` forensic note.

## [2.16.0] - 2026-05-15

### Added

- **bv-certstream `/sans` integration for SAN-sibling discovery**: `discover_brand_domains`'s SAN signal (`correlateSans`) now prefers the `BV_CERTSTREAM` service binding when present, falling back to direct crt.sh on failure. Mirrors the existing `/enumerate` pattern used by `discoverSubdomains` but with a distinct `/sans?domain=X` endpoint — different crt.sh query shape (`?q=X` apex vs `?q=%.X` subdomain) and different consumer-side filter (siblings keep cross-brand names; subdomains strip them). Threaded `certstream` through `DiscoverBrandDomainsOptions` and the `discover_brand_domains` tool registry. Routes traffic through Cloudflare egress (less IP-throttled than direct user-side calls) with the worker's 30s timeout cap (vs bv-mcp's 15s). Companion worker change: `bv-web/cloudflare/certstream-worker` (`/sans` route + `queryCrtShSans` handler).

### Fixed

- **SAN-correlator silently dropped tier-1 brand candidates under crt.sh throttling**: `correlateSans` was single-shot — one fetch attempt, error/timeout/429 silently returned an empty SAN bucket. Surfaced by the BrandAudit brand audit where amazon.com, microsoft.com, brand-zeta.example.com returned **zero candidates** despite high-confidence brand asserts; investigation showed `signalStatus.san: 'error'` for all three while ns/dmarc_rua/dkim_key_reuse succeeded. crt.sh is heavily IP-throttled and intermittently 5xx's on tier-1 brand queries (verified: direct `curl --max-time 20` to crt.sh timed out for 4 of 5 sampled brands during the audit run). Added jittered exponential-backoff retry (default 2 retries, 500ms base × 2^attempt with ±50% jitter) inside `correlateSans` — only on transient `error`/`rate_limited`/`timeout` results; partial-success (stream cap hit) is `ok` and not retried. New `maxRetries`/`initialBackoffMs`/`sleepFn` options for test override.

## [2.15.0] - 2026-05-15

### Added

- **WHOIS fallback via bv-whois shim Worker (PR #116)**: Resolves the "17 of 44 candidates return Unknown registrar" gap exposed by the BrandAudit audit — ccTLDs `.me/.de/.co/.us/.sh/.io` don't have public RDAP servers. Self-hosted WHOIS-over-TCP/43 shim Worker with KV-backed referral cache (7-day TTL, 15 hardcoded fast-path TLDs, live IANA fallback) and Hono `POST /lookup` route. Service-binding wired into `check-rdap-lookup` via new `BV_WHOIS` binding (mirrors `BV_CERTSTREAM` pattern); fallback fires at all 3 RDAP failure paths and fails open if the binding throws. New `metadata.registrarSource: rdap | whois | redacted | notfound | unknown` field surfaces provenance per finding.
- **`@blackveil/dns-checks/whois` sub-export**: Pure parser primitives (`parseWhoisResponse`, `parseIanaReferral`, `MAX_RESPONSE_BYTES`) usable from both bv-mcp and bv-whois without code duplication. 26 parser unit tests against real captured registry fixtures.
- **`packages/bv-whois/` workspace**: 6 source files (transport / resolver / lookup / app / index + Hono router) with 34 tests covering TCP transport, SSRF host validation, IANA referral cache, response-size cap, body-length enforcement (defends against chunked-encoding bypass), and Zod-validated request/response shapes.

### Fixed

- **BrandAudit brand audit RDAP extraction (PR #114)**: Extraction matched on `f.title.includes('Registrar')` but the actual finding title is `'Registration details'` — every candidate came back with `registrar: 'Unknown'`. Fixed to extract from structured `f.metadata.registrar`. Also corrected the classification baseline: was hardcoded `BrandAudit`, now uses each target's own registrar family with MarkMonitor / Com Laude / SafeNames variant normalization. Classification shifted from `0 consolidated / 47 shadow-IT` (largely incorrect) to `23 consolidated / 17 sprawl / 4 impersonation`.
- **CLAUDE.md drift (PR #115)**: Version reference, tool count, missing source-layout entries (`src/tenants/`, `src/oauth/`, several `src/lib/` modules), missing CI/CD workflows, `deploy:private` → `deploy:prod` (the former doesn't exist in `package.json`), `npm run dev` → `npx wrangler dev`. Trimmed redundant sections.

### Security

- **Closed 3 self-review findings before merging WHOIS feature**:
  - Octal IPv4 bypass in `validateHost` (e.g. `0177.0.0.1` → 127.0.0.1 via legacy octal parsing): reject any hostname whose every label is purely numeric.
  - Body-size cap bypass in `POST /lookup`: read body as text and enforce `MAX_BODY_BYTES` on actual length (Content-Length-only checks bypassable via chunked encoding).
  - Unvalidated shim response shape: Zod-validate `WhoisFallbackPayload` from `bv-whois` instead of casting; malformed payload → `source: 'error'`.
- Residual risk acknowledged: DNS rebinding (validateHost runs before DNS resolution). Mitigated by trust model — WHOIS server hostnames come only from the hardcoded TLD→server map or IANA referrals, both trusted sources.

### Changed

- `.gitleaks.toml` allowlist paths for `real-ipv4-address` and `phone-number` rules include `/__tests__/` (Vitest/Jest-style colocated test dirs) — consistent with the `real-email-address` rule's existing allowlist. Captured IANA contact data in test fixtures no longer trips false positives.
- Default `vitest.config.mts` excludes `scripts/brand-audit-*.spec.ts` — calibration specs that use `fs.readFileSync` belong in the node-env `vitest.calibration.config.mts`.

## [2.14.2] - 2026-05-14

### Fixed

- **SCAN_CACHE put-then-delete anti-pattern (Cluster F5, bv-web 2026-05-14 analytics)**: `bv-dns-security-mcp-SCAN_CACHE` was showing 27M puts paired with 13M deletes over a 7-day window. Root cause: `runWithCacheTracked` cached every result, then partial results (e.g. lookalike-timeout fallbacks) were immediately `kv.delete()`'d at the callsite in `src/handlers/tools.ts`. Added optional `shouldCache?: (result: T) => boolean` predicate to `runWithCache` + `runWithCacheTracked`; callsite passes `(r) => !r.partial` so partial results skip the put entirely. Side benefit: closes a sub-ms consistency window where a partial result could leak to a concurrent reader between put and delete. (PR #113)

## [2.14.1] - 2026-05-14

### Changed

- **CI tooling only — no runtime changes**: `@cloudflare/vitest-pool-workers` bumped 0.15.2 → 0.16.4. Added `test.dangerouslyIgnoreUnhandledErrors: true` to `vitest.config.mts` to suppress miniflare's pool-teardown WebSocket-disconnect events that vitest was reporting as 2 file-level errors even when 3103/3103 test assertions passed — the events come from workerd's communication WebSocket on shutdown, not from any test code. Force-set `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24=true` across all seven active workflows to silence the Node 20 deprecation warning while keeping action pins at v4 (avoids breaking-change risk from a major bump).
- **CHANGELOG backfilled for 2.14.0**: The 2.14.0 release commit was written before PR #111's discovery-precision fixes landed and only mentioned the Shadow Domain fix + esbuild override. The full 2.14.0 entry now reflects what actually shipped — corroboration gate, expanded infrastructure-providers allowlist, caller-asserted bypass, Slice 6 multi-tenant NS filter, streaming crt.sh SAN parser, Markov generator, shared infrastructure-providers module.

## [2.14.0] - 2026-05-13

### Added

- **Brand-discovery corroboration gate**: A candidate must be corroborated by ≥2 distinct signals OR be a single near-deterministic signal (`dkim_key_reuse`). Closes the LR-1..LR-3 leakage paths from the v2.14.0 "Zero False Positive" precision audit — single-signal `dmarc_rua@0.6` no longer surfaces unknown third-party aggregators (LR-1), single-signal NS no longer surfaces commodity-DNS / parking co-tenants (LR-2), and the `INFRASTRUCTURE_PROVIDERS` allowlist expanded 11 → 57 entries to cover known TLD-variant evasions like `cloudflare.io` / `salesforce.io` / `hubapi.com` and user-named gaps like `outlook.com` / `amazonses.com` / `mailgun.org` (LR-3).
- **Caller-asserted domain bypass**: Domains the operator passes in `candidate_domains` bypass the corroboration gate even at single-signal NS — the explicit listing IS the second corroboration. Restores discovery of real co-owned brand domains that share NS but lack DKIM key reuse (e.g. `blackveil.nz` / `blackveil.io` alongside `blackveil.com`).
- **Slice 6 — multi-tenant NS filter** (`src/tenants/discovery/shared-ns-hosts.ts`): Parking services and registrar-default NS providers (Sedo, ParkingCrew, GoDaddy `domaincontrol.com`, Namecheap `registrar-servers.com`) are filtered inside `ns-correlator.ts` before the confidence math. Hyperscale managed DNS (Cloudflare, Route 53, GCP) remains ownership-bearing because those providers assign unique NS hostnames per account.
- **Streaming crt.sh SAN parser**: Large-issuer brands return MB-scale crt.sh JSON; the SAN correlator now parses incrementally via `@streamparser/json-whatwg` and stops once the signal plateaus (100 redundant certs without a new sibling). Raises `maxCerts` cap to 200, timeout to 15s, byte ceiling to 25 MB.
- **Markov lookalike generator** (`src/tools/markov-generator.ts`): New trigram model seeds the active NS / DKIM signals with up to 20 generated candidates. Single-signal `markov_gen` is intentionally below the corroboration gate — it's a seed, not a verdict.
- **Shared infrastructure-providers module** (`src/tenants/discovery/infrastructure-providers.ts`): Single source of truth for the allowlist consumed by both the orchestrator filter and the dmarc-rua miner. Two-allowlist divergence is now structurally impossible; consistency enforced by `test/audits/dmarc-rua-processor-consistency.audit.test.ts`.

### Fixed

- **Shadow Domain Subdomain False Positive**: Updated the shadow domain discovery logic to correctly identify organizational subdomains (e.g., `dmarc.amazon.com`) as internal assets rather than "Shadow IT". Implemented a new `isSubdomainOf` utility and integrated it into `mineDmarcRua`, `discoverBrandDomains`, and the standard DMARC authorization check.
- **Dead constant drift**: `DEFAULT_SIGNAL_CONFIDENCE.dmarc_rua` aligned from `0.8` → `0.6` to match the miner's actual emission for `related` classification (LR-5).
- **Dependency Hardening**: Remediated four moderate severity vulnerabilities in `esbuild` (GHSA-67mh-4wv8-2f99) via a path-scoped `overrides` entry on `@esbuild-kit/core-utils` (drizzle-kit's transitive holding the vulnerable version). `npm audit`: 0 vulnerabilities.

### Tests

- New pinning tests for the corroboration gate (`test/discover-brand-domains-corroboration.test.ts`) and confidence math (`test/discover-brand-domains-math.test.ts`, locking the `san+markov < 0.5` invariant).
- New audit-layer regression nets: `test/audits/infrastructure-providers.audit.test.ts` (19 MUST_MATCH rows + negative controls), `test/audits/shared-ns-hosts.audit.test.ts` (12 MUST_MATCH parking + 6 MUST_NOT_MATCH hyperscale), `test/audits/discovery-signal-defaults.audit.test.ts` (default vs miner-emission consistency).

### Verified

- **Platform Tiers & Plan Limits**: Empirically verified all six platform tiers (Free, Agent, Developer, Enterprise, Partner, Owner). Confirmed that daily tool quotas, tool-specific overrides, and concurrency limits are strictly enforced at the MCP execution layer.
- **OWASP Top 10 Audit**: Completed a full codebase security audit. Confirmed robust protections against SQL injection, XSS, SSRF, and authentication failures.

## [2.12.0] - 2026-05-12

### Added

- **Multi-Tenant Brand Discovery (Phase 4)**: `POST /internal/tenants/discover` endpoint added. Supports multi-signal discovery (SAN, NS, RUA, DKIM) and auto-import of high-confidence candidates (≥ 0.85) to the tenant's portfolio.
- **Fingerprint Pre-flight Optimization (Phase 6)**: `POST /internal/tenants/scan` now performs a lightweight DNS fingerprint check before full execution. If the fingerprint matches the last known state and the scan is < 24h old, the cached result is reused, significantly reducing Worker CPU and D1 load. Use `force_refresh: true` to bypass.
- **Multi-Tenant Hammer Suite**: Added `scripts/chaos/tenant-chaos-v3.py` and Vitest integration tests to verify orchestrator efficiency, D1 contention handling, and audit-logging at scale.

### Changed

- **Tightened Free Tier Quotas**: Significantly reduced daily limits for unauthenticated users to protect platform resources and encourage API key registration (e.g., `scan_domain` reduced from 75/day to 5/day; `batch_scan` from 20/day to 1/day).
- **Protocol Compliance**: Aligned rate-limited responses with standard HTTP patterns by returning **HTTP 429 (Too Many Requests)** instead of HTTP 200. This includes global caps, per-IP minute/hour limits, and tiered daily quotas.

### Fixed

- **Production Config Injection**: Fixed `scripts/inject-private-config.cjs` to ensure `kv_namespaces`, `d1_databases`, and `analytics_engine_datasets` are correctly merged from private deployment configs into `wrangler.production.jsonc`.
- **CI Dependency Conflicts**: Resolved a peer dependency conflict between `wrangler` and `@cloudflare/workers-types` by pinning the latter to `4.20260511.1`.
- **Restored Build Scripts**: Restored missing `build:wasm` and `validate:internal-deps` scripts to `package.json` to fix CI Contract workflow failures.
- **Analytics Hook Regressions**: Resolved a test-suite crash caused by the missing `BV_WEB` service binding and restored integration coverage for queue consumer analytics.

## [2.10.19] - 2026-05-12

### Fixed

- **OAuth Re-Authorization Retry Logic**: Added logic to seamlessly retry OAuth re-authorizations after `403` failures to prevent token drift.

## [2.10.17] - 2026-05-10

## [2.10.16] - 2026-05-09

### Changed

- **Untracked 7 internal artifacts** (forward-only — not history-rewritten). Files kept locally and gitignored going forward; older tags ≤ v2.10.15 still contain them. All 7 were cleaned of secrets in the v2.10.8 history rewrite — no leak risk in older tags.
  - `phase8-monitoring.json` — phase rollout monitoring artifact
  - `scripts/phase7-validation.mjs`, `scripts/phase8-monitor.mjs`, `scripts/phase7-results.json` — internal phase rollout scripts/data
  - `reports/repo-audit-2026-04-06.html` — one-off internal audit
  - `docs/oauth-stripe-integration.md` — bv-web Stripe pairing details (kept private; self-hosters can ask)
  - `docs/MARKETING-BROCHURE.md` — commercial framing (better placed elsewhere than the OSS repo)

### Fixed

- **`npm audit` clears 4 moderate vulns** added when v2.10.15 introduced `drizzle-kit` as a devDep. drizzle-kit transitively pulled `@esbuild-kit/core-utils` which pinned `esbuild ~0.18.20` (GHSA-67mh-4wv8-2f99 — dev-server CVE). Added `overrides.esbuild: ^0.25.0` to force a non-vulnerable version. drizzle-kit only uses esbuild for build-time codegen so the dev-server CVE didn't apply to our usage, but the audit gate flagged it. `npm audit` now reports 0 vulnerabilities.

### Operational

- `.gitignore` patterns added: `/phase*-monitoring.json`, `/scripts/phase*-*.{mjs,json}`, `/docs/MARKETING-BROCHURE.md`, `/docs/oauth-stripe-integration.md`, `reports/repo-audit-*.html` so these can't accidentally re-stage.

## [2.10.15] - 2026-05-09

### Added

- **Drizzle migrations for Tenant D1 schemas** — closes the TODO from PR #105. Two migrations:
  - `src/tenants/db/migrations/registry/0000_minor_skaar.sql` — shared registry tables (`super_tenants`, `sub_tenants`, `tenant_keys`, `billing_events`) + `idx_billing_lookup` composite index.
  - `src/tenants/db/migrations/tenant/0000_clear_clea.sql` — per-sub-tenant tables (`domains`, `scans`, `findings`, `alerts`) + indexes including the `idx_alerts_active` partial index (`WHERE resolved_at IS NULL`).
- **`drizzle-kit ^0.31.10` devDep** + two drizzle configs (`src/tenants/db/drizzle.{registry,tenant}.config.ts`) targeting `d1-http` driver.
- **`npm run tenant:migrate`** (and per-DB variants) regenerates the SQL from the schema files.

### Changed

- Removed `TODO(tenant-d1-schemas)` comments from `src/tenants/db/schema/{registry,tenant}.ts` — now point at the generated migration paths.

### Operational

- 0 changes to existing source. Migrations are new artifacts; no production deploy semantics change.

## [2.10.14] - 2026-05-09

### Fixed

- **Default `SCAN_TIMEOUT_MS` raised 12s → 15s.** Production analytics over the last 7 days showed `scan_domain` p50 latency at 12,473 ms — fractionally above the prior 12s default — so roughly half of cold scans were racing the wall-clock timeout and returning partial results before the orchestrator finished its 16 leaf checks. 15s gives ~20% headroom over p50 and is comfortably under the bundled Workers CPU ceiling of 30s. Operator override up to 30s remains via the `SCAN_TIMEOUT_MS` env var.

### Added

- **`test/audits/tenant-capacity-readiness.audit.test.ts`** — 7 invariants codifying the Tenant-class capacity envelope: quota (`partner.scan_domain >= 2.5M`), quota-alias parity, scan timeout >= observed p50, per-check < scan timeout, and throughput projections that 2.5M-domain audits complete inside the 24h SLO. Tripped CI on the prior 12s timeout — the catch that motivated this PR.

### Changed

- **`test/config.spec.ts`** — `parseScanTimeout` assertions now reference the `SCAN_TIMEOUT_MS` constant instead of hardcoded literals so future bumps are a single-source-of-truth update.

### Operational

- `.gitignore`: added `reports/tenant-calibration-*.json` and `/scripts/tenant/` patterns for capacity-calibration tooling kept local-only.

## [2.10.13] - 2026-05-09

Enterprise tenant enablement — Phase 0 + start of Phase 1. No public-API behavior change for existing tools; adds quota headroom and the foundation for a multi-tenant orchestrator. Built TDD-first across 4 parallel agents in worktree isolation.

### Changed

- **`partner.scan_domain` daily quota raised 100K → 2.5M** (PR #102). The target enterprise scale includes 2.5M-domain portfolios; the prior cap blocked one-shot audits. Same change to the `scan` alias. Audit test `test/audits/tenant-scale-quota.audit.test.ts` locks the floor against future regression.

### Added

- **`src/tenants/adapters/`** — tenant-prefix-stamping adapters for D1/R2/KV (PR #103). Wrap each Cloudflare binding with a thin proxy that auto-stamps the tenant prefix on every read/write — call sites never need `WHERE tenant_id = ?` filtering. Adopted from the `webitte-hosting/emdash` pattern. Cross-tenant access via these adapters is impossible by construction. 17 unit tests covering prefix validation, key prefixing, list scoping, traversal rejection.
- **`src/tenants/discovery/san-correlator.ts`** — Subject Alternative Name (SAN) cert correlator (PR #104). Tier-1 signal in the brand-domain-discovery pipeline: query crt.sh for a seed domain, extract every SAN from the matched certs, filter to sibling domains (not seed, not subdomain), validate. Adopted from `bit4woo/teemo`. 10 unit tests including rate-limit/timeout/error paths and 5MB body cap with content-length pre-flight.
- **`src/tenants/db/schema/{registry,tenant}.ts`** — Drizzle schemas for the multi-tenant orchestrator (PR #105). Two databases: shared registry (super_tenants, sub_tenants, tenant_keys, billing_events) and per-sub-tenant (domains, scans, findings, alerts). Indexes for billing-lookup, scan-by-domain-time, scan-by-cycle, finding-by-domain-severity, and a partial alerts-active index. 46 unit tests using `getTableConfig` for structural assertions. **Migration generation deferred** — `drizzle-kit` is not yet a dependency; explicit `TODO(tenant-d1-schemas)` left in both files for the follow-up.

### Total

- **+76 unit tests** (17 + 10 + 46 + 3)
- **+17 source files** under `src/tenants/`
- **0 changes to existing source files** apart from the quota constant

## [2.10.12] - 2026-05-09

### Fixed

- **Analytics gap: `scan_domain` now emits `cacheStatus` blob.** Surfaced while building out the analytics drilldowns: the cache-effectiveness query reported `scan_domain` at **0 hits / 0 misses / 325,680 total** because the orchestrator's `tool_call` event left `blob8 = 'n/a'`. `tools/scan-domain.ts` returns `{ ...cached, cached: true }` on a top-level `cache:<domain>` hit but `handlers/tools.ts` wasn't threading that flag to `logToolSuccess`. Now passes `cacheStatus: result.cached ? 'hit' : 'miss'` from the dispatch case. `force_refresh: true` correctly reports `'miss'`. PR #101.

### Test

- New `test/scan-domain-cache-status.test.ts` (3 cases, RED→GREEN): cold call → `'miss'`, second call → `'hit'`, `force_refresh` → `'miss'`.

## [2.10.11] - 2026-05-09

Maintenance release — folds in the post-v2.10.10 work that wasn't yet shipped to production. No public API or behavior changes for normal callers; one prod-side change (removed temporary telemetry hook).

### Changed

- **Removed temporary `logExplainFindingRejection` telemetry hook** (`src/handlers/tool-args.ts`). 30-day analytics review showed `explain_finding` at 0 errors / 17 calls — the 27% rate that motivated the spike (2026-04-25) has fully resolved. Closed as Category C ("expected noise"). Closes [#77](https://github.com/MadaBurns/bv-mcp/issues/77).
- **Tightened `.gitleaks.toml`**: added path allowlists for `^test/`, `^packages/[^/]+/test/`, and `.github/CODEOWNERS`; added regex allowlist for `support@smithery.ai` (public business contact) and the `oldmail@retail.com` brochure narrative example. `customer-name` rule literal restored after the 2026-05-08 history rewrite mutated it. `phone-number` rule allowlists `^chaos-test-.*\.py$` for the pre-`scripts/chaos/` root location. `gitleaks detect` against full history now reports **0 findings** (was 103).
- **`docs/MARKETING-BROCHURE.md`**: replaced fictional `oldmail@retail.com` example with `oldmail@example.com` (clearly fictional, allowlisted).

### Fixed

- **CI rate-limit flake**: `test/index.spec.ts:1238` and `:1484` flaked on slow CI workers because `resetAllRateLimits()` only cleared the per-isolate `Map` while `rl:*` keys in the `RATE_LIMIT` KV namespace persisted with their 60s TTL across tests. New `resetAllRateLimitsKv(kv: KVNamespace)` helper paginates `kv.list({ prefix: 'rl:' })` and deletes every match (fail-soft). Wired into the existing `beforeEach`. Closes [#96](https://github.com/MadaBurns/bv-mcp/issues/96).

### Operational — history rewrite (no source-code impact)

On 2026-05-08 we ran `git filter-repo` twice across all 1,933+ commits and 82 tags:

1. **PII / dead-key scrub**: replaced prior customer-name and internal-hostname literals with generic placeholders, and 3 dead BV API keys (already revoked in prod) with `*_REDACTED_*`. Removed `.playwright-mcp/` browser-test snapshots and 2 internal docs (`docs/enterprise-architecture.md`, `docs/smithery-docs-nav.md`).
2. **OSS hygiene**: removed 6 internal-only docs from all history (`docs/architecture.md`, `docs/AS-BUILT.md`, `docs/phase8-golive.md`, `OAUTH_LOCAL_DEBUG.md`, `MCP.md`, `GEMINI.md`). Replaced one stale ref in `.github/instructions/scan-orchestration.instructions.md`. Added drift catchers to `.gitignore` (`/BENCHMARK_*.md`, `/CAPACITY_*.md`, `/Tenant-*.md`, `/*-Call-Prep.md`, `/AS-BUILT.md`, `/phase*-golive.md`, `/MCP.md`, `/GEMINI.md`).

Both rewrites force-pushed `main` and 82 tags. Anyone with a local clone needs:

```
git fetch origin --prune --prune-tags --tags --force && git reset --hard origin/main
```

GitHub-managed `refs/pull/*` retain pre-rewrite blobs (only visible via `git clone --mirror`); not reachable via normal `git clone`. See [#37](https://github.com/MadaBurns/bv-mcp/issues/37) for the announcement comment.

### Test infra

- **`.dev/analytics-30d.mjs`**: now auto-loads `CF_ANALYTICS_KEY` from `.dev.vars` (fallback chain: `CF_ANALYTICS_TOKEN` env → `CF_ANALYTICS_KEY` env → `.dev.vars` line). Added 3 query sections (session lifecycle by client type, error rate by client × tool, cache hit% by tool) and a `TOOL=` filter for per-tool drilldown. Internal-only (gitignored) — no public-surface change.

## [2.10.10] - 2026-05-08

### Security / Hardening — full-codebase audit, 10 findings closed (0 critical, 3 high, 4 medium, 3 low)

**HIGH**

- **SSRF: BIMI logo URL fetched without host validation (H2).** The `l=` and `a=` tag values come from a TXT record at `default._bimi.<domain>` and are entirely attacker-controlled. Pre-fix only `startsWith('https://')` + `endsWith('.svg')` were checked, leaving Cloudflare-internal hostnames and userinfo-spoofed URLs (`https://attacker@internal/...`) reachable despite the runtime `global_fetch_strictly_public` flag. Added `validateOutboundUrl()` in `src/lib/sanitize.ts` and `safeFetch` wrapper in `src/lib/safe-fetch.ts`; `src/tools/check-bimi.ts` now passes `safeFetch` instead of raw `fetch`. The package's `validateBimiSvg()` calls the wrapper transparently — blocked URLs surface as the existing "BIMI logo fetch failed" finding rather than an unhandled exception.
- **SSRF: HTTP redirect follower didn't validate redirect targets (H3).** Both `src/tools/check-http-security.ts` `fetchWithRedirects()` and the package-level `followRedirects()` only checked the redirect's scheme. An attacker controlling a domain's HTTPS response could redirect to any HTTPS URL, including CF-internal hostnames. Initial fetch (to `https://<validated-domain>`) keeps raw `fetch`; every redirect target now goes through `safeFetch`. Same fix in the package — embedders that pass raw `fetch` are documented as responsible for their own SSRF protection.
- **Internal `/tools/*` and `/analytics/*` lacked defense-in-depth bearer auth (H1).** Pre-fix the only gate was `isPublicInternetRequest()` (cf-connecting-ip absence). A misconfigured upstream that forwarded the header would expose the entire surface — `/tools/batch` accepts up to 8,000 DoH lookups per call without rate limiting, and `/analytics/*` leaked per-key telemetry. Added `internalLenientAuthGate` as an _opt-in_ check: enabled only when `REQUIRE_INTERNAL_AUTH=true` AND `BV_WEB_INTERNAL_KEY` is set. Default off so deploying 2.10.10 doesn't break the existing bv-web service binding (verified against bv-web's `bv-mcp-client.ts`, which doesn't currently send `Authorization` on `/internal/tools/call`). Rollout: ship 2.10.10 → update bv-web's service client to attach `Bearer ${BV_WEB_INTERNAL_KEY}` → deploy bv-web → flip `REQUIRE_INTERNAL_AUTH=true` on bv-mcp.

**MEDIUM**

- **Owner-tier OAuth JWTs bypassed `OWNER_ALLOW_IPS` for the full 90-day TTL (M1).** The IP gate was only enforced once at `/oauth/authorize` consent. Anyone briefly on an allowlisted IP (compromised dev box, shared VPN, ephemeral cloud instance) could mint a token usable from any subsequent IP for 90 days, with no revocation route reachable from the public surface. The JWT branch in `src/lib/tier-auth.ts` now re-checks `OWNER_ALLOW_IPS` for `claims.tier === 'owner'`, downgrading to `partner` on mismatch — mirrors the existing `BV_API_KEY` path. Empty/unset allowlist preserves backward compatibility for self-hosted dev installs.
- **`get_provider_insights.provider` had no max length (M2).** `z.string().min(1)` only — capped only by the 10 KB body limit, inconsistent with the `.max(200)` on every other string field including the sibling `generate_dkim_config.provider`. Added `.max(200)`.
- **`/internal/tools/call` had no body-size limit (M3).** `c.req.json()` was called with no pre-parse guard; `/internal/tools/batch` (correctly) caps at 256 KB. A service-binding caller could force the Worker to materialize an arbitrarily large payload before Zod rejected it. Now reads via `c.req.text()` and rejects with HTTP 413 above `MAX_REQUEST_BODY_BYTES` (10 KB, mirrors public `/mcp`).
- **Fuzzing alert fan-out: no per-tick dedup or cap (M4).** `handleFuzzingScan` ran every 15 min and re-alerted every flagged principal each tick. A sustained fuzzer (or rotating-IP attacker) drove repeat alerts that would hit Slack incoming-webhook rate limits. Added `fuzz:alerted:<principalId>` KV marker (1 h TTL) and `MAX_ALERTS_PER_TICK = 10` ceiling — converts the failure mode from O(N principals × 4 ticks/h) to O(min(N, 10) × 1 alert/h).

**LOW**

- **JWT tier claim accepted full 6-tier enum (L1).** `TierSchema.safeParse(claims.tier)` accepted `free | agent | developer | enterprise | partner | owner`, but minting paths only produce `owner | developer | enterprise`. Tightened to `JwtIssuableTierSchema = z.enum(['owner', 'developer', 'enterprise'])` so a future regression in `putCode` that quietly stores `tier: 'partner'` becomes a schema failure rather than a silent privilege grant.
- **OAuth authorize echoed ZodError messages on 400 (L2).** `src/oauth/authorize.ts` returned `Invalid authorization request: ${err.message}` from both GET and POST handlers, leaking schema field names and constraint descriptions to unauthenticated callers before `redirect_uri` was validated. `register.ts` and `token.ts` both use a static string already (per their own JSDoc); `authorize.ts` was the missed sibling. Now returns `'Invalid authorization request'` verbatim.
- **`cf-connecting-ip` not redacted in unhandled-exception logs (L3).** `SENSITIVE_KEY_PATTERN` used `^ip$` (anchored) — only matched the bare key `"ip"`, not `"cf-connecting-ip"`. The global error handler at `src/index.ts:235` would log client IPs in cleartext on unhandled Worker exceptions. Pattern updated to `(^ip$|cf-connecting-ip|...)`.

### Added

- `src/lib/sanitize.ts` — `validateOutboundUrl(url)` boundary check (https-only, no userinfo, hostname → `validateDomain`).
- `src/lib/safe-fetch.ts` — fetch wrapper that runs validateOutboundUrl on the destination before delegating to `fetch`. Throws `TypeError` on a blocked target so callers' existing network-error handlers absorb it cleanly.
- `src/internal.ts` — `internalLenientAuthGate` middleware applied to `/tools/*` and `/analytics/*`.
- Tests (TDD red → green for every finding):
  - `test/validate-outbound-url.test.ts`, `test/safe-fetch.test.ts` (H2/H3 helpers)
  - `test/internal-tools-analytics-auth.test.ts` (H1 gate behavior)
  - `test/tier-auth-owner-jwt-ip.test.ts` (M1 IP-rebind regression)
  - `test/tier-auth-jwt-enum.test.ts` (L1 tightened enum, full owner/developer/enterprise allow + free/agent/partner/nonsense reject)
  - `test/internal-tools-call-body-limit.test.ts` (M3 413 + small-body regression guard)
  - `test/fuzzing-alert-dedup.test.ts` (M4 cooldown + cap)
  - `test/log-cf-ip-redaction.test.ts` (L3 redaction)
  - `test/oauth/authorize-zod-leak.test.ts` (L2 generic message)
  - `test/schemas/tool-args.spec.ts` — provider max-length cases (M2)

### Changed

- `src/lib/tier-auth.ts` JWT branch: tier validated against narrower `JwtIssuableTierSchema`; owner-tier IP re-check now applied. Removed unused `TierSchema` import.
- `src/oauth/authorize.ts` — both GET and POST 400 paths return static `'Invalid authorization request'`.
- `src/lib/log.ts` — `SENSITIVE_KEY_PATTERN` extended to redact `cf-connecting-ip`.
- `src/scheduled.ts` — `handleFuzzingScan` adds per-principal cooldown marker + per-tick cap.
- `src/internal.ts` — `/tools/call` reads body via `c.req.text()` and enforces `MAX_REQUEST_BODY_BYTES`; lenient auth gate registered before route handlers (Hono middleware-order requirement).
- `src/schemas/tool-args.ts` — `GetProviderInsightsArgs.provider` adds `.max(200)`.
- `src/tools/check-bimi.ts`, `src/tools/check-http-security.ts` — pass `safeFetch` to package-level checks.
- `packages/dns-checks/src/checks/check-http-security.ts` — `followRedirects` JSDoc documents the SSRF contract for embedders.

### Operational

- All 207 test files pass (2,662 tests). Typecheck + ESLint clean.

## [2.10.9] - 2026-05-08

### Security / Hardening

- **OAuth misconfig fails fast at first RTT, not after consent.** v2.10.8 was deployed to production without `OAUTH_SIGNING_SECRET`. Discovery, register, authorize, and the consent dance all succeeded; only `/oauth/token` failed (500 server*error) — claude.ai surfaced it as the opaque "Couldn't connect" \_after* the user had committed to the consent flow. Root-caused by chaos-walking the live flow.
- **`oauthAvailability` three-state gate** added at `src/index.ts`. Every OAuth route (`/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource`, `/oauth/register`, `/oauth/{authorize,token}`) now dispatches through `oauthGuarded`, which returns `503 service_unavailable` (with JSON body per RFC 6749 §5.2) when `ENABLE_OAUTH=true` but `OAUTH_SIGNING_SECRET` is missing or under 32 bytes. `404 Not Found` is reserved for `ENABLE_OAUTH != 'true'` ("feature off"), preserving the semantic distinction OAuth clients can render different UI for.
- **`OAUTH_SIGNING_SECRET` constant promoted to `src/lib/config.ts`** (`OAUTH_SIGNING_SECRET_MIN_BYTES = 32`) plus an `isValidOAuthSigningSecret(s)` helper, so the route layer and the inner token signer share the same gate. The token-handler 500 path remains as defense in depth — exercised by direct unit tests, no longer reachable from outside the route.

### Added

- **Chaos test `test/chaos/oauth-misconfiguration.chaos.test.ts`** — walks every OAuth route under three env states (`OAUTH_SIGNING_SECRET` undefined, < 32 bytes, `ENABLE_OAUTH=false`) and asserts the wire shape (503 vs 404, error code, no leaked token shape).
- **Audit test `test/audits/oauth-readiness-gate.audit.test.ts`** — locks the contract via static analysis of `src/index.ts`: forbids bare `isOAuthEnabled` / `env.ENABLE_OAUTH ===` checks at the route layer, requires every OAuth route to dispatch through `oauthGuarded`, requires the `OAuthAvailability` type union to remain exactly `"ready" | "disabled" | "misconfigured"`. Catches future regressions at lint time.

### Changed

- **`test/oauth/token.spec.ts`**: the two tests that asserted 500 on missing/short signing secret now assert 503 (the route gate intercepts first). Inner-handler 500 path is preserved as defense in depth.

### Operational

- **Production rotation**: `OAUTH_SIGNING_SECRET` (64-byte hex) generated and pushed via `wrangler secret put` on 2026-05-08; `BV_API_KEY` rotated again the same session as routine hygiene. Both validated against live production.

## [2.10.8] - 2026-05-07

### Security

- **Rotated `BV_API_KEY` and redacted four leaked owner-tier tokens from git history.** Two committed scripts (`scripts/phase7-validation.mjs:21`, `scripts/phase8-monitor.mjs:19`) carried real owner keys as `process.env.BV_API_KEY || '...'` fallback defaults. Three additional hex tokens surfaced in past commits to `.mcp.json`, `scripts/tranco-{scan,deep-scan}.mjs`, and `scripts/chaos/chaos-test-wasm.py`. All four are invalidated in production (old keys → 401, new key → 200). `git filter-repo --replace-text` rewrote main, all branches, and all 79 tags; `allow_force_pushes` was lifted for the rewrite then restored. Both committed scripts now hard-fail on missing env var rather than fall back to a literal.
- **`gitleaks` signal-to-noise**: per-rule `.gitleaks.toml` allowlists (PII rules scoped to docs/test/scan-artifact paths; env-var-default patterns whitelisted) drop the repo-wide leak count from 10,161 → ~108 without loosening any actual secret-detection rules.

### Added

- **Audit `test/audits/no-tracked-secrets.audit.test.ts`**: scans every tracked file (via Vite `import.meta.glob('?raw')`) for BV-key, AWS-key, and PEM-header patterns, with explicit exclusions for legitimate test fixtures. TDD: `git stash` round-trip confirmed RED → GREEN.
- **Audit `test/audits/tool-quota-coverage.audit.test.ts`**: requires every tool in `TOOL_DEFS` to be either in `FREE_TOOL_DAILY_LIMITS` or in a new `INTENTIONALLY_UNLIMITED_TOOLS` set — never both, never neither. Forces the limit-vs-unlimited decision into PR diff.
- **Contract `test/contracts/oauth-tier.contract.test.ts`**: locks `CustomerOAuthTierSchema` to `developer | enterprise` only; rejects `agent` per the documented "Paid OAuth Tiers" contract.

### Changed

- **`check_dane_https` and `check_svcb_https` now have explicit per-IP daily limits (200/day each)**, mirroring `check_dane`. Previously they were governed only by baseline per-IP rate limiting. Surfaced by the new tool-quota-coverage audit; remaining 49 tools were already covered.
- **`CustomerOAuthTierSchema` narrowed from `['agent','developer','enterprise']` to `['developer','enterprise']`.** The `agent` tier is reachable via static API key only, never via OAuth — `bv-web`'s `PLAN_TO_MCP_TIER` mapping never returns `agent`. The schema now matches the documented contract. No runtime impact for any existing OAuth caller.
- **`FUZZ_THRESHOLDS` audit upgraded from shape-only to exact-value `toEqual`**. Future drift in either direction now requires updating both `src/lib/config.ts` and `test/audits/fuzzing-config.audit.test.ts` in the same PR diff, surfacing the change in code review.
- **`@cloudflare/vitest-pool-workers` bumped `^0.13.3 → ^0.15.2`** so the bundled `workerd` (`1.20260430.1`) supports the pinned `compatibility_date: 2026-04-22`. Eliminates the "requested 2026-04-22 falls back to 2026-03-17" warning that appeared on every test run.

### Operational

- **Manual-deploy mode**: `auto-deploy-main.yml` renamed to `auto-deploy-main.yml.disabled` while `CLOUDFLARE_API_TOKEN` is intentionally absent from the GitHub `production` environment. The v2.10.6 fail-fast guards correctly turned every main push red — disabling the workflow stops the noise. Re-enable: upload the token, then `git mv` back. Active ship path is `npm run deploy:private` from local.
- **Branch protection tightened**: added `File hygiene check` to required status checks (now 4: `build-and-test`, `Secret & PII scan`, `Dependency audit`, `File hygiene check`). `allow_force_pushes` and `allow_deletions` both `false`.

## [2.10.7] - 2026-05-07

### Fixed

- **CI release pipeline silently skipped npm + Cloudflare for v2.10.2 through v2.10.6** — `.github/workflows/publish.yml` used a warn-and-skip pattern (`echo skip=true >> $GITHUB_ENV`) when `NPM_TOKEN` or `CLOUDFLARE_API_TOKEN` was missing, gating downstream steps with `if: env.skip != 'true'`. The job exited `success` while publishing nothing. The MCP Registry and GitHub Release jobs ran fine (different secrets), so the workflow looked green for five consecutive releases. Production was running pre-v2.10.2 code until a manual deploy on 2026-05-07. Mirrored the `auto-deploy-main.yml` fail-fast pattern across all three publish.yml gates so missing secrets become a red CI signal.

### Added

- **Audit test for the silent-skip anti-pattern** — `test/audits/workflow-secret-check.audit.test.ts` scans every `.github/workflows/*.yml` (via Vite `?raw` imports) and asserts (a) no workflow writes `skip=true` to `$GITHUB_ENV`, and (b) every `if [ -z "$*_TOKEN" ]` guard ends with `exit 1`. Catches the regression at lint time before another five releases vanish.

## [2.10.6] - 2026-05-07

### Added

- **Fuzzing detection** — the worker now records error events from suspicious traffic patterns (unknown tool enumeration, JSON-RPC method enumeration, Zod argument fuzzing, auth probing) into a KV-backed sliding-window counter, and the existing 15-min cron emits a `fuzzing_suspected` alert via `ALERT_WEBHOOK_URL` when any principal trips the threshold. Detection is fail-soft — KV unavailable, webhook 500, or any other infrastructure failure must not break the request path. Principals are identified by `keyHash` for authenticated traffic and `ipHash` (FNV-1a of cf-connecting-ip) for anonymous; raw IPs never appear in alert payloads. New module surface: `src/lib/fuzzing-detector.ts`, `src/lib/fuzzing-counter.ts`, `src/schemas/alerting.ts`, `handleFuzzingScan` in `src/scheduled.ts`. Threshold config: `FUZZ_THRESHOLDS` in `src/lib/config.ts` (single source of truth, audited). v1 thresholds are conservative (×3 the plan defaults) to stay silent for one week of baseline collection before lowering.
- **`RATE_LIMIT` KV in test bindings** — required for the new integration tests.

### Testing

- 28 new tests across all 6 layers of the testing pyramid (unit / integration / contract / audit / subcutaneous E2E / chaos), each written first and watched fail per TDD. Full suite: 2587 pass.

## [2.10.5] - 2026-05-07

### Security

- **hono 4.12.14 → 4.12.18** — pulls in fixes for [GHSA-9vqf-7f2p-gf9v](https://github.com/advisories/GHSA-9vqf-7f2p-gf9v) (`bodyLimit()` chunked-encoding bypass) and [GHSA-69xw-7hcm-h432](https://github.com/advisories/GHSA-69xw-7hcm-h432) (`hono/jsx` HTML injection). Neither was exploitable in our codebase — we don't use Hono's `bodyLimit()` middleware (our custom `readRequestBody` in `src/mcp/request.ts` already streams chunks and checks bytes incrementally per the advisory's recommendation), and we don't import `hono/jsx` anywhere. Update is for clean `npm audit` output and defense-in-depth on transitive code paths.

## [2.10.4] - 2026-05-07

### Added

- **`ipHash` analytics dimension** — Cloudflare Analytics Engine `mcp_request` events now record an `i_`-prefixed FNV-1a hash of `cf-connecting-ip` as `blob11`, and `tool_call` events record it as `blob10`. This enables per-IP traffic investigation via the existing analytics pipeline; without this dimension, `src/lib/analytics.ts` only stored country/clientType/sessionHash/keyHash and there was no way to attribute traffic to a specific IP. The hash is lossy by design — equal IPs hash equally and a defender investigating a known suspect can hash client-side and filter, while a leak of the analytics dataset doesn't directly expose addresses. Filter via `WHERE blob11 = '<ipHash>'` (mcp_request) or `blob10 = '<ipHash>'` (tool_call).
- **Per-IP analytics CLI** — `IP=<addr> CF_ANALYTICS_TOKEN=... node .dev/analytics-30d.mjs [days]` now emits per-IP daily volume + tool breakdown sections. The script computes the FNV-1a `i_<hex>` hash locally so no IP ever leaves the operator's machine.

## [2.10.3] - 2026-05-07

### Security

- **`/internal/*` Host-header bypass closed** — removed the `Host: localhost:*` branch in the internal-route guard so an attacker who can spoof the Host header on a public-internet request can no longer skip the `cf-connecting-ip` gate. Cloudflare always sets `cf-connecting-ip` on public requests, making it the authoritative signal; the guard is now driven by a pure `isPublicInternetRequest()` helper. Defense-in-depth — likely not exploitable in production today.
- **`/internal/trial-keys/*` now requires `BV_WEB_INTERNAL_KEY`** — these routes mint API credentials and previously relied solely on the network-level guard. Added a `trialKeysAuthGate` middleware mirroring the `/oauth/grants` pattern: 503 if `BV_WEB_INTERNAL_KEY` is unset (mis-deploy), 401 on missing/wrong bearer.
- **PKCE verification is now constant-time** — `verifyPkce` decodes the challenge to bytes and compares against `SHA-256(verifier)` via the shared `constantTimeEqual` helper instead of string `===`. Not realistically exploitable due to SHA-256 preimage resistance and the 60s single-use code TTL, but eliminates the timing side-channel inconsistency with the rest of the auth code.
- **JWT `alg=HS256` pinned in verify** — `verifyJwt` now parses the header and rejects anything other than `HS256` before HMAC checking (RFC 8725 §3.1). Defense-in-depth against algorithm-confusion / downgrade attacks.

### Testing

- 16 new tests added across `test/internal-guard.spec.ts`, `test/internal-trial-keys-auth.spec.ts`, `test/oauth/pkce.spec.ts`, and `test/oauth/jwt.spec.ts` — written first and watched fail per TDD. Full suite: 2553 pass.

## [2.10.2] - 2026-05-06

### Fixed

- **OAuth consent endpoint critical bug** — endpoint required authentication before rendering consent page, causing 100% registration failure (302 redirects to `/sign-in` instead of showing consent form). Fixed by switching from `requireUserWithTenants` (throwing) to optional `getAuthenticatedUser` (non-throwing), allowing public access with two-state UI rendering. Verified live: HTTP 200, all 9 MCP clients passing, chaos test 58/58 (100%). Expected registration success improvement: 0% → ~90%+.
- **Profile accumulator upsert efficiency** — parallelized per-category weight updates in `handleIngest` to reduce lock contention and improve throughput (commit 944641f).

### Added

- **Phase 7-8 testing infrastructure** — comprehensive validation test suite including pressure tests (10+ domains), chaos tests (rapid requests, malformed inputs, invalid tools), false positive audit (confirms no regressions), and edge case validation (11 scenarios). All tests passing: 7/7 baseline health checks, 58/58 chaos tests.
- **Phase 8 monitoring** — `scripts/phase8-monitor.mjs` provides 7-point health check (OAuth Discovery 2/2, OAuth Endpoints 3/3, MCP Core 1/1, Integration 1/1). `phase8-monitoring.json` captures baseline for production surveillance.
- **Pressure/chaos test suite** — `scripts/pressure-chaos-test.mjs` with 50+ domains across categories (healthy, minimal DNS, subdomains, complex email, edge cases, rate limiting, timeouts) for production resilience validation.

### Changed

- **OAuth enablement** — Phase 4 hidden probe and Phase 7-8 full enablement completed. OAuth 2.1 endpoints now fully operational with tier-based access control (Free, Developer, Enterprise). Stripe subscription integration active.
- **Documentation** — Added comprehensive as-built reference (`docs/AS-BUILT.md`, 22.6 KB) and marketing brochure (`docs/MARKETING-BROCHURE.md`, 17.0 KB). Updated OAuth-Stripe tier mapping and agent tier documentation. Phase 8 go-live package complete.
- **Dependencies** — wrangler 4.85 → 4.87 (latest features and security patches).

### Security

- **OAuth 2.0 compliance** — RFC 6749, 7636 (PKCE), 8414 (Authorization Server Metadata) fully compliant. All 18 security checks passed, 0 critical/high/medium vulnerabilities identified.
- **Rate limiting** — per-tier enforcement verified operational (Free 300/day, Developer 10k/day, Enterprise 50k+/day).
- **External dependency validation** — `sanitizeReturnTo()` verification confirms protection against open redirect attacks.

### Docs

- **AS-BUILT.md** — comprehensive technical reference including architecture diagrams, OAuth 2.1 details, JWT token format, session management (2-hr TTL, auto-refresh), Stripe integration flow, production deployment status, testing results, security controls, rollback plan (<5 min), monitoring procedures, API reference, file structure, build instructions.
- **MARKETING-BROCHURE.md** — customer-facing positioning document with problem statement (78% lack DMARC, $5.3B annual losses), 51 security checks, real-world attack paths, customer outcomes, ROI, pricing tiers, getting started guide, deployment options, industry recognition, case studies, 15+ FAQ entries, success metrics.
- **oauth-stripe-integration.md** — integration guide with 10-step OAuth flow, tier comparison tables, error handling, configuration reference, monitoring guide, FAQ (10 questions).
- **phase8-golive.md** — go-live checklist, customer communication templates, support runbooks (5 common issues), emergency rollback plan, monitoring metrics targets.

### Testing

- **Chaos testing** — all 9 MCP client types validated (claude_code, cursor, vscode, claude_desktop, windsurf, mcp_remote, blackveil_dns_action, bv_claude_dns_proxy, unknown). p50 485ms, p95 2245ms, 0 5xx errors, 100% success rate.
- **Security audit** — 18/18 checks passed covering authentication, authorization, input validation, CSRF/XSS, sensitive data, OAuth 2.0 compliance, error handling, logging, external dependencies.
- **Production verification** — OAuth endpoint: HTTP 200 (fixed), Discovery: RFC 8414 compliant, all bindings verified (8/8).

## [2.10.1] - 2026-04-25

### Fixed

- **CI: Security workflow** — replaced `gitleaks/gitleaks-action@v2` with a self-installed pinned binary (`gitleaks 8.30.1`). The repo's Actions allowlist (`patterns_allowed: ["MadaBurns/*"]`) had been silently rejecting the third-party action since 2026-04-22, causing every Security run to `startup_failure` with 0 jobs created. Replicates the action's incremental scan behavior — PRs scan `base..head`, pushes scan `before..sha` (fallback `HEAD~1..HEAD` for fresh branches).

### Security

- **postcss 8.5.8 → 8.5.10** (transitive dev dep via `tsup`/`vitest`/`vite`) — resolves [GHSA-qx2v-qp2m-jg93](https://github.com/advisories/GHSA-qx2v-qp2m-jg93) (XSS via unescaped `</style>` in CSS Stringify Output). Dev-only impact; no production runtime exposure.

## [2.10.0] - 2026-04-25

### Security

- **OAuth 2.1 enabled in production** — `OAUTH_SIGNING_SECRET` (HS256, 32-byte random hex) uploaded via `wrangler secret put`, and `OAUTH_ISSUER=https://dns-mcp.blackveilsecurity.com` pinned as a hardening var against Host-header spoofing of discovery metadata. Discovery endpoints at `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource` are live and return the pinned issuer. Rotation runbook: `scripts/oauth/README.md`.

### Changed — Reliability (2026-04-25, analytics-informed)

- **`check_spf`** — top-level DNS failures (timeout, DoH HTTP error, invalid response) now return a structured `CheckResult` with a `missingControl: true` finding (`errorKind: 'timeout' | 'dns_error'`) instead of throwing. Previously these propagated to the MCP caller as generic errors (~17.9% of direct `check_spf` calls over 30 days).
- **`batch_scan`** — replaced the sequential `for` loop with a bounded worker pool (default `concurrency: 3`) and a total wall-clock budget (default `budgetMs: 25_000`, leaving 5s Worker headroom). Domains that don't finish within budget return `error: 'batch_budget_exceeded'`. New `BatchScanOptions`: `budgetMs`, `concurrency`, `scanFn` (test injection). Production `p95`/`p99` was previously pinned at 28s; the new cap bounds single-domain stalls without starving other items in the batch.
- **`check_http_security`** — wrapped in a `TOTAL_BUDGET_MS = 10_000` cap covering dual-fetch + WAF body + package-level fetch. On budget exhaustion the tool returns `checkStatus: 'timeout'`, `score: 0`, and a high-severity `missingControl` finding. Caps a rare bimodal outlier observed in production (one domain drove `p99`/`max` to 28s while `p50` stayed at 3ms).
- **Client detection** — added `bv_load_test` client type (matches `bv-{load,chaos,tranco}-{test,scan}` user-agents). `scripts/tranco-scan.mjs` and `scripts/tranco-deep-scan.mjs` now send `User-Agent: bv-tranco-scan/1.0` so internal load-test traffic is segmented away from real-client `unknown` in analytics.

### Added

- **`scripts/oauth/prod-probe.py`** — Two-mode production OAuth probe. `--mode=smoke` POSTs a full junk payload to `/oauth/token` and asserts `400 invalid_grant` (verifies routing past the Zod/rate-limit gates). `--mode=e2e` runs the full `register → authorize → token → /mcp` flow against a live owner `BV_API_KEY` and asserts ≥40 tools in `tools/list`.
- **`scripts/oauth/README.md`** — Rotation and rollback runbook for the OAuth signing secret.
- **`explain_finding` telemetry spike (time-boxed, 2026-04-25)** — `src/handlers/tool-args.ts::logExplainFindingRejection` emits a sanitized `result: 'explain_finding_rejected'` log event when Zod rejects the tool's arguments, recording the rejected field, a 64-char-truncated value, and the Zod issue code. Diagnosing a 27% error rate (10/37 calls). Scheduled for removal or conversion into a schema fix once 7 days of data is reviewed (see `docs/plans/2026-04-25-analytics-findings-tdd-plan.md` Workstream D).
- **`.dev/analytics-30d.mjs`** — local script for ad-hoc Cloudflare Analytics Engine queries (daily volume, tool popularity, error rates, latency percentiles, client types, geo, tier breakdown, rate-limit hits, and a `check_http_security` per-domain outlier probe). Requires a CF API token with `Account Analytics:Read`:
  ```bash
  CF_ANALYTICS_TOKEN=$(grep '^oauth_token' ~/.wrangler/config/default.toml | sed 's/.*= *"\(.*\)"/\1/') \
    node .dev/analytics-30d.mjs 7
  ```

### Docs

- **README + client-setup + architecture + CLAUDE.md**: tool count updated 41/44 → 51 (current `tools/list` output). `docs/client-setup.md` now documents OAuth 2.1 as a third auth path alongside Bearer / `?api_key=`, including discovery endpoints, the register → authorize → token flow, PKCE constraints, and a link to the probe + rotation runbook. CLAUDE.md `Bindings` table now includes `OAUTH_SIGNING_SECRET` and `OAUTH_ISSUER`.
- **README + CLAUDE.md + troubleshooting**: `bv_load_test` client type documented. New batch/SPF/HTTP-security resilience behaviors documented in CLAUDE.md "Conventions" and `docs/troubleshooting.md` "Common Errors".

## [2.9.2] - 2026-04-21

### Added

- **MCP Registry listing** — published as `com.blackveilsecurity/dns` v2.9.2 on the [MCP Registry](https://registry.modelcontextprotocol.io). `server.json` added for registry publishing; `mcpName` field added to `package.json`.
- **Tool count assertion test** — CI now validates the tool count matches the declared total, preventing stale counts in docs.
- **CI auto-publish to MCP Registry** — `publish.yml` now pushes `server.json` to the registry on version tags alongside the existing npm + Cloudflare deploy steps.
- **Privacy policy link** — added to README footer linking to `https://www.blackveilsecurity.com/privacy`.

### Fixed

- **npm publish resumed** — the publish gap from 2.6.4 → 2.9.2 was caused by a GitHub Actions billing pause. Versions 2.6.5–2.9.1 were deployed to Cloudflare Workers but not published to npm. All changes are now included in this release.
- **README tool count** — corrected ASCII art diagram from "44 MCP tools" to "51 MCP tools" to match the actual `tools/list` output.

## [2.9.1] - 2026-04-19

### Changed

- **Dev dependencies**: bumped `wrangler` to `^4.83.0`.
- **Repo tooling**: added `.intent/` workspace config and new harness scripts (`scripts/context-usage-test.py`, `scripts/conversation-sim.py`, `scripts/output-usage-test.py`) plus tranco scan-result snapshots under `scripts/`. Dev-only; no runtime or published-package impact.
- **`.gitignore`**: removed duplicate `.mcp.json` entry.

## [2.9.0] - 2026-04-19

### Added

- **OAuth 2.1 authorization server for Claude mobile custom connector** — six new routes wired into the Hono app:
  - `POST /oauth/register` — RFC 7591 Dynamic Client Registration with redirect-URI allowlist, one-time `client_secret_basic` (hashed at rest), registration rate-limit (10/min per IP, fixed window).
  - `GET /oauth/authorize` — consent page with restrictive CSP (`default-src 'self'; script-src 'none'; form-action 'self'`), `X-Frame-Options: DENY`, plain-text 400 for pre-redirect_uri-verification errors (no HTML, no open-redirect vector).
  - `POST /oauth/authorize` — consent form handler with per-IP fixed-window rate-limit (5/min — pinned `expiresAt` prevents indefinite lockout), re-validates original query via `_q` hidden field, constant-time `BV_API_KEY` check, enforces `OWNER_ALLOW_IPS` at consent (see Changed).
  - `POST /oauth/token` — `authorization_code` grant with PKCE S256 verification, one-time code consumption (atomic `consumeCode`), HS256 JWT issuance (90-day TTL), enforces ≥32-byte `OAUTH_SIGNING_SECRET` floor per RFC 7518 §3.2, per-IP rate-limit (30/min).
  - `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata.
  - `GET /.well-known/oauth-protected-resource` — RFC 9728 metadata pointing at the resource at `<issuer>/mcp`.
- **HS256 JWT utility** (`src/oauth/jwt.ts`): `signJwt` / `verifyJwt` / `newJti` built on Web Crypto HMAC-SHA256. Signature verified BEFORE payload parse (defense against parser bugs). `clockSkewSeconds: 30` from `config.ts` tolerates reasonable clock drift between worker and client.
- **KV-backed OAuth storage** (`src/oauth/storage.ts`): clients, codes, and revocation denylist under `oauth:` prefix. `consumeCode` is atomic (get-then-delete), preventing code replay under concurrent token requests. Revoked JTIs stored with bounded TTL matching JWT lifetime.
- **OAuth JWT in Bearer auth path** (`src/lib/tier-auth.ts`): three-segment tokens route through `verifyJwt` → `isRevoked` → owner-claim check at the top of `resolveTier`. On any verify failure (bad signature, wrong issuer/audience, expired, revoked), falls through silently to existing static-key / service-binding cascade — no double-401, no information leak.
- **Shared `parseOwnerAllowIps` helper** (`src/lib/config.ts`): trims, filters empty entries, treats whitespace-only input as "no gate." Used by both consent gate and static-key path for consistent semantics.
- **OAuth Zod schemas** (`src/schemas/oauth.ts`): per-endpoint request validation with static error descriptions (no Zod `error.message` leakage to clients).

### Changed

- **`OWNER_ALLOW_IPS` gate moved to consent step** (`src/oauth/authorize.ts`): previously enforced only at `/mcp` in `tier-auth.ts:167-173`. Since the OAuth JWT carries `tier: 'owner'` for 90 days, the gate now runs at `POST /oauth/authorize` before `BV_API_KEY` verification. Net effect: stolen owner credential from a non-allowlisted IP still downgrades to partner (static-key path unchanged), AND cannot mint an owner JWT (new consent gate). JWTs already issued to allowlisted IPs work from anywhere for their TTL — use `revokeJti` to kill specific tokens.
- **Global CSP hardened with `form-action 'self'`** (`src/index.ts`): blocks cross-origin form submissions to `/oauth/authorize`, closing a CSRF vector that would otherwise be open.

### Security

- **PKCE S256 only** — `plain` rejected at schema layer.
- **Constant-time PKCE verification** — computed challenge compared to stored challenge via SHA-256 digest + byte-wise XOR.
- **`client_secret` never round-trips** — stored hashed (SHA-256) in KV; only the plaintext from the DCR response is usable by the client, and DCR is one-shot.
- **Static `'Request body failed validation'` on Zod failures** at `/oauth/token` — no parser-internal detail leaks into `error_description`.
- **Discovery metadata** includes only the grant types and PKCE methods this server actually accepts (no wildcards).

### Env bindings

- **New secret**: `OAUTH_SIGNING_SECRET` — HS256 signing key, ≥32 bytes, upload via `wrangler secret put`. Token endpoint returns 500 with static error until populated.
- **New optional var**: `OAUTH_ISSUER` — issuer override. When unset, `resolveIssuer()` derives from request URL origin (correct for typical deployments; set this only if behind a proxy that mangles Host).

## [2.8.1] - 2026-04-18

### Added

- **Issue tracker triage automation** (`.github/workflows/triage-issues.yml`): on `issues: [opened, edited]`, matches six promotional-pattern regexes against title + body; applies `possibly-promotional` label and posts a single automated comment on initial open. Labels only — never auto-closes — so genuine feature requests aren't silently dropped. Workflow reads untrusted event payload fields via `env:` (no expression-injection risk).
- **Issue template config** (`.github/ISSUE_TEMPLATE/config.yml`): disables blank issues, adds structured contact links for Discussions, Security Advisories, and vendor-outreach routing. Forces issue authors to pick a template.

### Changed

- **`production` environment protection**: now requires admin approval + `protected_branches: true` deployment branch policy (applied via API, not in-repo). Affects CI-driven `publish.yml` Cloudflare and npm publish steps once their secrets are configured.
- **GitHub Actions allowlist**: restricted from `all` to `selected` — only GitHub-owned actions, verified-marketplace actions, and `MadaBurns/*` reusable workflows are permitted. Current workflows verified compatible.

## [2.8.0] - 2026-04-18

### Added

- **`DohOutcome` discriminated type** (`src/lib/dns-types.ts`, `src/lib/dns-transport.ts`): DoH transport now returns a discriminated `{ kind: 'ok'; response } | { kind: 'error'; reason: 'timeout' | 'network' | 'parse' | 'http' }` outcome. Callers can distinguish transport failures from "no records" results. Legacy `DohResponse | null` shape still available via `toNullable()`.
- **Unconfirmed secondary-resolver sentinel** (`src/lib/dns-transport.ts`): `confirmWithSecondaryResolvers` returns `{ kind: 'unconfirmed' }` when both bv-dns and Google DoH fail. `queryDoh` falls back to the primary result instead of treating "both resolvers down" as "confirmed absent," eliminating false-negative downgrades.
- **Session analytics on KV failure** (`src/lib/session.ts`): `createSession` accepts optional `AnalyticsClient`; emits `{ degradationType: 'kv_fallback', component: 'session' }` when the KV write fails. Wired via `src/mcp/dispatch.ts` and `src/index.ts`.
- **Per-IP KV advisory lock** (`src/lib/rate-limiter.ts`, `src/lib/config.ts`): `withIpKvAdvisoryLock` + `checkScopedRateLimitKVWithAdvisory` — bounded (≤500ms TTL, single 200ms retry) cross-isolate advisory lock activated only under in-memory contention on the same IP. Zero added latency on uncontended paths.
- **Adaptive-weight cross-isolate convergence** (`src/lib/profile-accumulator.ts`, `src/tools/scan-domain.ts`): `publishAdaptiveWeightSummary` + `getAdaptiveWeights` — isolates converge on identical `(profile, provider)` weight vectors within a 60-second KV TTL window while telemetry is flowing. Static-weight fallback on cache miss or accumulator outage.
- **WAF/CDN challenge classification** (`src/tools/check-http-security.ts`): Cloudflare and Akamai challenge pages are fingerprinted (`server` header + body "Just a moment..." match). Short-circuits to `checkStatus: 'error'` with `metadata: { wafChallenge: <name> }` and a single info finding instead of emitting misleading header-missing findings against a challenge page. Score zeroed on the direct-call path to match the scan-domain reconciliation.
- **Provider-detection degradation flag** (`src/tools/check-mx.ts`, `src/tools/scan/post-processing.ts`): `CheckResult.metadata.providerDetectionFailed = true` when the provider-signature fetch fails. Post-processing respects the flag and skips provider-informed DKIM severity adjustments instead of silently degrading.
- **DNSSEC transport-error classification** (`src/tools/check-dnssec.ts`): DNS transport failures surface as `checkStatus: 'error'` (via the inner-check "DNSSEC check failed" finding sentinel) instead of "not configured." Narrow `DnsQueryError` catch preserved so non-DnsQueryError exceptions still propagate.
- **Degradation event dedup + FNV collision probe** (`src/lib/analytics.ts`): `emitDegradationEvent` accepts optional `scanId` and dedups `(scanId, degradationType, component)` triples within a 60-second rolling window. `doubles[0]` carries `hashCollisionSuspected` (0/1) from an opportunistic in-memory FNV-1a collision cache (10k-entry LRU, production-path zero cost). `scanId` generated once per scan in `scanDomain`.
- **`CheckResult.metadata` field** (`packages/dns-checks/src/types.ts`): additive optional `metadata?: Record<string, unknown>` for carrying diagnostic signals (`providerDetectionFailed`, `wafChallenge`, `dnsError`, etc.). Non-breaking; Zod schema uses plain `z.object` so the field is stripped on validation boundaries rather than rejected.
- **Chaos regression harness** (`test/chaos/invariants.spec.ts`): 11 deterministic regression tests, one per invariant across P1–P8. Reverting any single production fix causes exactly one test to fail. Synchronous fault injection only — no `setTimeout`-based races.

### Changed

- **Error-path log truncation** (`src/lib/log.ts`): verified `MAX_ERROR_STRING_LENGTH = 1024` bound is preserved (error severity keeps four times the context of info/warn severities). Regression test pins the behavior.
- **Runtime `SENTINEL_TTL_SECONDS = 10`** (`src/lib/cache.ts`): tests now pin the bounded sentinel TTL plus the `.then`/`.catch` cleanup ordering so a racing poller always observes the cached result before the sentinel is cleared.

### Fixed

- **Dependency audit** (`package-lock.json`): bumped `hono` transitively to ≥4.12.14 to resolve moderate advisory `GHSA-458j-xx4x-4375` (hono/jsx SSR — unused by this project, but flagged by `npm audit --audit-level=moderate`).

## [2.7.1] - 2026-04-14

### Fixed

- **`check_svcb_https` wire-format parsing** (`packages/dns-checks/src/checks/check-svcb-https.ts`): Cloudflare DoH JSON returns HTTPS (type 65) records in RFC 3597 wire format (`\# <length> <hex>`) rather than the human-readable presentation form. The previous regex-based parsers (`parseAlpn`, `hasEch`, `parsePriority`) only recognised presentation format, so every domain whose HTTPS record was resolved via Cloudflare DoH was incorrectly flagged with `HTTPS record missing ALPN parameter` and `HTTPS record does not advertise HTTP/2`. Added `parseHttpsRecordWire()` that detects the `\# ` prefix, walks the DNS-name labels of TargetName, and decodes SvcParams to extract priority, ALPN protocol list, and ECH presence. Presentation-format parsers retained for the Google DoH fallback path which already returns presentation form. Tests in `test/check-svcb-https.spec.ts` were previously mocking presentation strings (which Cloudflare never returns), masking the bug — added two new tests using real Cloudflare wire-format hex and a synthesised multi-label TargetName fixture.

## [2.7.0] - 2026-04-14

### Added

- **7 new intelligence tools** for Cloudflare Workers:
  - `check_rbl` — Check MX server IP reputation against 8 DNS-based Real-time Blocklists (Spamhaus ZEN, SpamCop, UCEProtect L1/L2, Mailspike, Barracuda, PSBL, SORBS)
  - `check_dbl` — Check domain reputation against Spamhaus DBL, URIBL, and SURBL with bitmask return code decoding
  - `cymru_asn` — Map domain IPs to Autonomous System Numbers via Team Cymru DNS service with high-risk ASN flagging
  - `rdap_lookup` — Fetch domain registration data via RDAP (modern WHOIS) with IANA bootstrap, domain age calculation, and newly-registered domain detection
  - `check_fast_flux` — Detect fast-flux DNS behavior via multi-round DoH queries comparing IP rotation and TTLs
  - `check_dnssec_chain` — Walk the DNSSEC chain of trust from root to target domain, reporting DS/DNSKEY linkage and algorithm strength at each zone level
  - `check_nsec_walkability` — Assess zone walkability risk by analyzing NSEC3PARAM configuration (iterations, salt, opt-out)
- **Shared IP utilities** (`src/lib/ip-utils.ts`) — IPv4/IPv6 reversal and private IP detection for RBL/ASN lookups
- **NSEC3PARAM record type** (type 51) added to DoH query layer
- **Explanation templates** for all 7 new tool categories in `explain_finding`

### Fixed

- **CI `contract` job** — replaced hardcoded `/Users/adam/.cargo/bin/wasm-pack` path with PATH-resolved `wasm-pack` in `build:wasm` script, fixing CI failures across all PRs

## [2.6.7] - 2026-04-10

### Added

- **Score Stability layers** — three targeted mitigations for transient upstream variance that was causing repeat scans of the same domain to occasionally return different scores:
  - **DNSSEC AD flag confirmation probe** (`src/tools/check-dnssec.ts`): when the primary Cloudflare resolver reports "DNSSEC validation failing" (AD=false with DNSKEY+DS records present), a confirmation query is fired to Google DoH. If Google confirms AD=true, the check re-runs with the corrected flag. Resolves the observed edge-node flapping between score 100 (passing) and 75 (failing) on the same domain.
  - **HTTP security dual-fetch with header union** (`src/tools/check-http-security.ts`): two parallel HEAD requests are fired per domain and the 8 browser security headers are merged using union semantics before analysis. Eliminates score variance from CDN edge nodes returning different header sets within a single request.
  - **Transient zero retry in `scanDomain()`** (`src/tools/scan-domain.ts`): any check that returns `checkStatus='error'` with `score=0` (a thrown DNS or HTTPS exception caught by `safeCheck()`) is retried once with a fresh DNS query cache. Max 3 retries per scan, capped at 3 seconds of the 12-second scan budget, 2.5s per-retry timeout. Eliminates the worst-case multi-check zero-out swings (observed Δ52 on keenetic.io, Δ30 on vkuserphoto.ru, Δ20 on reddit.com pre-fix).
- **`scripts/chaos/score-stability-test.py`** — parameterized chaos test for measuring cross-request score stability. Scans N domains across R rounds with `force_refresh` and compares scores category-by-category. Supports loading domains from Tranco JSON files via `--from`. Measured stability: 0% drift at 20 domains, ~5% at 100 domains, ~6.5% at 200 domains (all at concurrency=3).
- **Score Stability section in `docs/scoring.md`** — documents per-request determinism, cross-request variance sources, the three mitigation layers, observed drift rates, and remaining variance sources for users who need consistent scoring.

### Fixed

- **`degradedStatuses` cleanup on successful retry**: when a retry recovers a previously-errored check, its category is now removed from the `degradedStatuses` map so post-processing does not re-apply the zero score to the recovered result.

## [2.1.20] - 2026-04-01

### Added

- **Authentication Hardening** — added `REQUIRE_AUTH` toggle to strictly enforce API key usage. When enabled, the server rejects all unauthenticated requests with 401 Unauthorized, providing a "private mode" for sensitive deployments.
- **Freemium Quota Visibility** — anonymous users now receive `x-quota-tier: free` and other quota-tracking headers in tool responses, aligning the developer experience for free and paid tiers.
- **Enhanced Permission Mapping** — refactored the Wasm policy engine to use an explicit tool-to-mode mapping for all 27+ tools, replacing pattern-based matching with strict architectural enforcement.

### Fixed

- **Git Secret Hygiene** — added `UNLIMITED_KEY_DO_NOT_COMMIT.txt` and `.mcp.json` to `.gitignore` to prevent accidental leakage of sensitive local configuration and master keys.

## [2.1.19] - 2026-04-01

### Added

- **Generic Scoring Engine** — decoupled from concrete DNS checks, using string-keyed categories and a three-tier pure functional formula.
- **WASM Policy Engine** — integrated `bv-wasm-core` for high-performance, tamper-resistant permission checks and token estimation.
- **Modernized Documentation** — completely rewritten README.md, CLAUDE.md, and scoring docs to reflect the new architecture and client-aware formatting.

### Fixed

- **Session revival race condition** — hardened tombstone logic in both memory and KV stores to prevent terminated sessions from being incorrectly revived after a DELETE request.

## [2.1.18] - 2026-04-01

### Added

- **`scripts/chaos/chaos-test-clients.py`** — comprehensive chaos test covering all 9 detected MCP client types
  (`claude_code`, `cursor`, `vscode`, `claude_desktop`, `windsurf`, `mcp_remote`, `blackveil_dns_action`, `bv_claude_dns_proxy`, `unknown`). 56 assertions across 10 sections: session lifecycle per client, format auto-detection (interactive → compact / non-interactive → full), explicit format override, `api_key` query param auth, Bearer vs `api_key` precedence, 9-client concurrent burst, legacy SSE per UA, session edge cases (missing, revival, tombstone, malformed), protocol guards (Content-Type, body size, GET without Accept), and batch JSON-RPC.

## [2.1.17] - 2026-04-01

### Changed

- CLAUDE.md: documented `?api_key=` query param auth, SPF `~all` soft-fail downgrade rule, and Smithery listing/configSchema integration.

## [2.1.16] - 2026-04-01

### Changed

- Documentation: updated Claude Code API key setup to use `?api_key=` query parameter as primary method; added Smithery connection instructions; updated test count.

## [2.1.15] - 2026-04-01

### Added

- **`api_key` query parameter auth** — bearer token can now be passed as `?api_key=` in the URL, enabling auth for clients that only support URL configuration (Smithery, URL-only MCP configs). Header takes precedence when both are present.
- **MCP tool annotations** — every tool definition now includes `group` (`email_auth` | `infrastructure` | `brand_threats` | `dns_hygiene` | `intelligence` | `remediation` | `meta`), `tier` (`core` | `protective` | `hardening`), and `scanIncluded` flag. Fields are included in `tools/list` responses and backward-compatible.
- **npm package exports** — `McpTool`, `TOOLS`, and `TOOL_SCHEMA_MAP` now exported from `blackveil-dns` for consumers who need the tool definitions at build time.
- **Smithery configSchema** — `smithery.yaml` now declares the `apiKey` parameter with `x-to: {query: api_key}` for seamless Smithery Connect integration.

### Fixed

- **SPF `~all` soft-fail downgraded when DMARC enforces** — SPF soft-fail (`~all`) findings are now lowered to `info` severity when the domain has an enforcing DMARC policy (`p=quarantine` or `p=reject`). The RFC-recommended `~all` posture was being incorrectly flagged as a risk in deployments where DMARC already prevents spoofing.
- **DMARC `pct` parameter parsed correctly** — `pct=<100` is now parsed from DMARC records when checking SPF enforcement context. Previously the `pct` check was missed on records that include the percentage tag.

### Changed

- **CI publishes `@blackveil/dns-checks` sub-package** — the `publish.yml` release workflow now publishes `packages/dns-checks` to npm alongside the root package on every version tag.

## [2.1.0] - 2026-03-30

### Added

- **`map_supply_chain`** — Map third-party service dependencies from DNS records. Correlates SPF includes, NS delegates, TXT verifications (39 SaaS patterns), SRV services, and CAA issuers into a unified dependency graph with trust level classification and risk signals (stale integrations, shadow services, insecure protocols, security tooling exposure)
- **`analyze_drift`** — Compare current security posture against a previous baseline; classifies drift as improving/stable/regressing/mixed with per-category deltas
- **`validate_fix`** — Re-check a specific control after applying a fix; returns fixed/partial/not_fixed verdict with propagation hints
- **`generate_rollout_plan`** — Generate phased DMARC enforcement timeline with exact DNS records per phase (aggressive/standard/conservative timelines)
- **`resolve_spf_chain`** — Recursively resolve the full SPF include chain with tree visualization, DNS lookup counting against RFC 7208 10-lookup limit, and detection of circular includes, void lookups, and redundant paths
- **`discover_subdomains`** — Discover subdomains via Certificate Transparency logs. Uses `bv-certstream-worker` service binding for cached data with crt.sh fallback. Detects shadow IT, expired services, wildcard exposure, and multi-CA sprawl
- **`map_compliance`** — Map scan findings to compliance frameworks: NIST 800-177, PCI DSS 4.0, SOC 2 Trust Services Criteria, CIS Controls v8. Shows pass/fail/partial status per control with related findings
- **`simulate_attack_paths`** — Analyze current DNS posture and enumerate 9 specific attack paths (email spoofing, subdomain takeover, DNS hijack, TLS stripping, XSS, clickjacking, cert misissuance, DKIM key compromise) with severity, feasibility, steps, and mitigations
- **Provider-aware fix plans** — `generate_fix_plan` now detects Google Workspace, Microsoft 365, Cloudflare, AWS, and 9 other providers to emit exact step-by-step console instructions with dependency-aware ordering
- Provider knowledge base (`provider-guides.ts`) — extensible static map of 13 provider detection signals and fix guides
- TXT hygiene analysis module (`txt-hygiene-analysis.ts`) — shared constants for 39 SaaS verification patterns and SPF cross-reference data

### Fixed

- Domain validation errors for IP addresses and label length now surface descriptive messages instead of generic "An unexpected error occurred"
- crt.sh queries now use `&exclude=expired` to prevent HTTP 503 on popular domains with large certificate histories

### Changed

- Tool count: 33 → 41 (8 new tools)

## [2.0.11] - 2026-03-28

### Fixed

- **HTTP security headers false negatives on redirecting domains.** `checkHTTPSecurity` used `redirect: 'manual'` without following redirects, causing it to analyze headers on 301/302 responses instead of the final destination. Domains like `nist.gov` (which 301s to `www.nist.gov`) were incorrectly reported as missing CSP, X-Frame-Options, and other headers that the final destination actually serves. Added `followRedirects()` to traverse up to 3 hops, including Cloudflare Workers opaque redirect responses (status 0).
- **2048-bit RSA DKIM keys incorrectly flagged as "below recommended."** `analyzeKeyStrength` in `dkim-analysis.ts` classified all keys with < 550 base64 chars as `strength: 'medium'`, which mapped to a "Below recommended RSA key" finding. A standard 2048-bit RSA key is ~392 chars and falls in this range. Split the threshold so keys below ~380 chars (sub-2048-bit) remain `'medium'`, while actual 2048-bit keys (380-549 chars) are classified as `'info'` — meeting the current minimum standard.

## [2.0.10] - 2026-03-27

### Security

- Hardened release baseline with incremental security safeguards and validation cleanups.

### Documentation

- Refined release documentation and metadata notes for clearer operator guidance.

## [2.0.9] - 2026-03-27

### Added

- MCP tool metadata: every tool definition in `tool-schemas.ts` now includes `group` (`email_auth` | `infrastructure` | `brand_threats` | `dns_hygiene` | `intelligence` | `remediation` | `meta`), `tier` (`core` | `protective` | `hardening`, omitted for non-scoring tools), and `scanIncluded` (boolean indicating participation in `scan_domain` parallel orchestration). Fields are included in `tools/list` responses and are backward-compatible — older clients ignore them.
- New exported types `ToolGroup` and `ToolTier` in `tool-schemas.ts`.
- `test/tool-schemas.spec.ts`: 10-test suite validating metadata completeness, type validity, and scan-inclusion consistency for all 33 tools.

## [2.0.8] - 2026-03-27

### Security

- `BV_API_KEY` static fallback comparison in `tier-auth.ts` changed from `===` (timing-unsafe) to SHA-256 hash comparison (constant-time). Primary auth paths (KV cache, service binding) were already safe.

### Fixed

- README license badge updated from MIT to BUSL-1.1 to match actual license.
- README test count updated from 800+ to 1090+, coverage from ~95% to ~90%.
- README tools table updated from 15 to 22 tools, coverage table from 13 to 20 categories.
- Broken documentation links removed (`docs/coverage.md`, `docs/security-and-observability.md`).
- MCP resource content (`resources.ts`) updated from 50 checks / 10 categories to 57+ checks / 20 categories.
- CONTRIBUTING.md test count updated.
- SUPPORT.md broken link to non-existent `docs/coverage.md` removed.

## [2.0.3] - 2026-03-25

### Fixed

- **Scoring: missing controls no longer pass security checks.** `buildCheckResult` now sets `passed = false` when findings indicate a missing security control — via `scoreIndicatesMissingControl()` (critical/high severity + deterministic/verified confidence) or explicit `missingControl: true` metadata. Previously, a domain with no SPF record (critical, -40) still scored 60/100 and passed.
- **Scoring: hardening tier uses `result.passed` instead of raw score.** The hardening tier bonus calculation now respects the `passed` flag from `buildCheckResult` rather than checking `score >= 50` directly. This prevents checks with absent controls (BIMI, DANE, TLS-RPT) from contributing hardening bonus points.
- **BIMI: validates DMARC enforcement when record exists.** BIMI check now queries DMARC policy regardless of whether a BIMI record is present. When DMARC is not enforcing (p=none), BIMI scores as failed with a medium-severity finding, since mail clients will not display the logo. Previously, a valid BIMI record with DMARC p=none scored 100/100.
- **BIMI/DANE/TLS-RPT: "not found" findings carry `missingControl: true` metadata.** Ensures these hardening-tier checks do not pass when their underlying control is absent, even though their severity (info/low/medium) is below the confidence-gate threshold in `scoreIndicatesMissingControl()`.
- `scoreIndicatesMissingControl()` moved from `scoring/engine.ts` to `scoring/model.ts` to allow `buildCheckResult` to use it without circular dependencies. Re-exported from engine for backward compatibility.

## [1.5.0] - 2026-03-18

### Added

- **MCP prompts support**: agent-led growth optimizations for MCP discoverability.
- **Tier-based rate limiting**: API key authentication resolves to tiers (free, agent, developer, enterprise) with per-tier daily quotas via Durable Objects.
- **Analytics observability**: MCP client detection from user-agent, country/client/tier context threading, session lifecycle events, SQL query builders for Analytics Engine, webhook alerting for Slack/Discord, cron-based alerting.
- **Performance**: scan-scoped DNS query cache to deduplicate redundant queries, batched sensitive subdomain probes (max concurrency 5), increased adaptive weight fetch timeout (50ms → 200ms).

### Fixed

- Service binding URL path corrected for tier-auth validation endpoint.
- Tier-auth debug logging removed; `Headers.entries()` TypeScript error fixed.
- Rate-limit test updated to expect tier-based quota headers for authenticated requests.

## [1.4.0] - 2026-03-17

### Added

- **5 new MCP tools** (17 → 22 total):
  - `check_http_security`: HTTP security header audit (CSP, X-Frame-Options, COOP, CORP, Permissions-Policy, Referrer-Policy, X-Content-Type-Options).
  - `check_dane`: DANE/TLSA record validation for MX and HTTPS certificate pinning.
  - `check_mx_reputation`: Mail server DNSBL lookup and PTR/FCrDNS validation.
  - `check_srv`: SRV record discovery for email, calendar, messaging, and other services.
  - `check_zone_hygiene`: SOA serial consistency and sensitive subdomain exposure detection.
- `scan_domain` now runs **14 checks** in parallel (was 12), adding HTTP Security and DANE.
- DNS library additions: PTR and SRV query helpers, TLSA record parser.

### Changed

- License changed from MIT to Business Source License 1.1 (BUSL-1.1).
- Test SPDX headers updated to BUSL-1.1.

### Security

- Error output sanitized and IPv4 validation added for new tools.
- Undici CVEs patched via npm override (7.18.2 → 7.24.4).

## [1.3.0] - 2026-03-15

### Added

- **2 new MCP tools** (15 → 17 total):
  - `check_shadow_domains`: Alternate-TLD variant discovery with email spoofing risk assessment.
  - `check_txt_hygiene`: TXT record audit for stale verifications, SaaS exposure, and cross-domain trust.
- Public-suffix library for brand name extraction.
- Shadow domains and TXT hygiene added to `CheckCategory` scoring system.
- Pre-commit hook to block committing sensitive directory paths.

### Changed

- Two-phase DNS probing for `check_lookalikes` and `check_shadow_domains`: Phase 1 NS existence filter reduces unnecessary queries.

### Fixed

- MCP session recovery after expiry for Claude Desktop.
- Lookalike variant generation dot mismatch and TXT hygiene DNS failure handling.

### Security

- Defense-in-depth hardening from DevSecOps review.

## [1.2.0] - 2026-03-13

### Added

- **Universal MCP transport support**: three first-party transports — Streamable HTTP, native stdio, and legacy HTTP+SSE — all driven by a single shared executor.
- **Shared MCP executor** (`src/mcp/execute.ts`): transport-neutral request processing layer (validation, rate limiting, session management, dispatch, analytics) consumed by all transports.
- **Native stdio transport** (`src/stdio.ts`): first-party `blackveil-dns-mcp` CLI binary for local-only MCP clients (Claude Desktop, etc.) via the `blackveil-dns` npm package.
- **Legacy HTTP+SSE compatibility**: `GET /mcp/sse` bootstrap stream and `POST /mcp/messages?sessionId=...` message endpoint for older MCP clients that have not migrated to Streamable HTTP.
- **JSON-RPC batch request support**: `POST /mcp` accepts JSON arrays of requests, returning a JSON array of responses (non-streaming) per the JSON-RPC 2.0 specification.
- Legacy SSE stream management module (`src/lib/legacy-sse.ts`) with heartbeat keepalive and graceful cleanup.
- `SERVER_VERSION` single source of truth (`src/lib/server-version.ts`) used by all transports.
- Comprehensive tests for batch requests (4 cases), stdio transport (5 cases), and legacy HTTP+SSE (2 cases).

### Changed

- `src/index.ts` refactored from monolithic transport handler into a thin HTTP adapter delegating to the shared executor.
- `src/mcp/dispatch.ts` now accepts `createSessionOnInitialize` and `existingSessionId` options for transport-specific session semantics.
- `src/mcp/request.ts` batch parsing: non-empty JSON arrays now succeed as `isBatch: true` instead of being rejected.
- `tsup.config.ts` emits a second `stdio` entry point alongside the existing `index` entry.
- `package.json` adds `bin` field (`blackveil-dns-mcp`), `exports.stdio` sub-path, and `mcp:stdio` script.
- `GET /mcp` now strictly requires `Mcp-Session-Id` header (returns 400 without it) — legacy SSE bootstrap moved to dedicated `/mcp/sse`.
- `DELETE /mcp` accepts session ID from both `Mcp-Session-Id` header and `?sessionId=` query parameter for cross-transport compatibility.

### Fixed

- Empty JSON-RPC batch arrays now correctly return a JSON-RPC error (-32600 Invalid Request) instead of being silently rejected.

## [1.1.0] - 2026-03-13

### Changed

- MX IP-target and DNS-query-failure findings downgraded from `high` to `medium` to match MX zero-importance scoring weight.
- `MX_HIGH` explanation entry severity updated to `medium` for consistency.
- `check_spf` now treats shared-platform SPF trust-surface findings as informational by default and only elevates them when weak DMARC enforcement and relaxed alignment corroborate the exposure.
- Free-tier daily quotas raised: `scan_domain` 25 → 75/day, `check_lookalikes` 10 → 20/day, `compare_baseline` 100 → 150/day per IP.

### Added

- Context-aware scoring profiles for `scan_domain`: five named profiles (`mail_enabled`, `enterprise_mail`, `non_mail`, `web_only`, `minimal`) that adapt importance weights based on detected domain purpose. Phase 1: auto-detection runs and is reported in the structured result (`scoringProfile`, `scoringSignals`), but only explicit `profile` parameter values activate different weights. New types `DomainProfile` and `DomainContext` exported from the public package API.
- `scan_domain` now returns a second content block containing machine-readable structured JSON (`score`, `grade`, `passed`, `maturityStage`, `maturityLabel`, `categoryScores`, `findingCounts`, `timestamp`, `cached`) wrapped in `<!-- STRUCTURED_RESULT -->` delimiters. CI/CD consumers can parse this reliably instead of regex-matching the text report.
- `buildStructuredScanResult()` and `StructuredScanResult` type exported from `src/tools/scan/format-report.ts` and the public package API.
- Publishable ESM npm package metadata, bundled public API entrypoint, and `prepack` build flow for consuming the scanner core as `blackveil-dns`.
- Public package exports for reusable scanner functions (`scanDomain`, `check*`, `explainFinding`, scoring helpers, validation helpers) without exposing Worker transport internals.
- Package API regression coverage in `test/package-api.spec.ts`.
- Private deployment override workflow via `wrangler.private.example.jsonc`, ignored `.dev/wrangler.deploy.jsonc`, and `npm run deploy:private` so real Cloudflare KV and Analytics bindings stay out of the public repo.
- Regression coverage for DMARC-aware SPF trust-surface severity in `test/check-spf.spec.ts`, `test/spf-trust-surface.spec.ts`, and `test/handlers-tools.spec.ts`.
- Dangling MX detection: MX hostnames that do not resolve to A or AAAA records are flagged as `medium` severity.

### Fixed

- Profile detection now correctly handles Null MX (RFC 7505) domains as `non_mail`/`web_only` instead of `mail_enabled`.
- Profile detection now defaults to `mail_enabled` when MX DNS query fails, instead of misclassifying as `non_mail`/`web_only`.
- `scan_domain` error path now preserves explicit profile override instead of silently dropping it.
- `scan_domain` tool schema description now lists all 12 checks including BIMI and TLS-RPT.
- MCP resource documentation corrected: "50+ checks in 13 categories" (was "50 checks in 10 categories").
- README check counts corrected for BIMI (2→1), TLS-RPT (2→1), Lookalikes (3→1).
- Scoring documentation (CLAUDE.md, docs/scoring.md, resources.ts) updated to reflect actual importance weights (Subdomain Takeover=3, NS=0, CAA=0) and added scoring profile documentation.
- Critical penalty documentation updated to reflect verified-confidence-only condition introduced in v1.0.3.
- Source file references in docs/scoring.md updated from barrel re-export to actual implementation files.
- Merged duplicate `### Added` section in CHANGELOG v1.0.3 entry.

## [1.0.3] - 2026-03-07

### Changed

- `check_subdomain_takeover` now reports unresolved third-party CNAME takeover signals as `high` (potential) instead of `critical`.
- Global scan critical penalty now applies only when at least one `critical` finding is confidence-qualified as `verified`.
- `check_dkim` now consolidates duplicate selector-probe key-strength findings across selectors to reduce repeated scoring penalties for identical key profiles.

### Added

- Regression coverage for takeover potential-severity behavior in `test/check-subdomain-takeover.spec.ts`.
- Regression coverage for verified-critical global penalty behavior in `test/scoring.spec.ts`.
- Regression coverage for DKIM duplicate key-strength consolidation in `test/check-dkim.spec.ts`.
- Cloudflare Analytics Engine dataset binding support (`MCP_ANALYTICS`) for request and tool usage telemetry.
- `/health` response now includes analytics runtime status (`analytics.enabled`) for operational verification.

### Fixed

- Analytics Engine payload schema now uses a single index per data point to match platform limits and prevent `writeDataPoint(): Maximum of 1 indexes supported` warnings.
- Reduced in-isolate KV rate limiter race amplification by serializing per-IP `get/check/put` updates.
- Added unauthenticated session-creation throttling (`30/min` per IP) for `initialize` and new SSE session bootstrap.
- Bounded in-memory session fallback with LRU eviction (`2000` max active sessions) to reduce memory-pressure abuse risk.
- Domain validation now rejects IPv4 literals across standard and alternate numeric forms (short-form, octal, hex, dword), including public-IP and dotted-numeric payloads (for example `192.0.2.53`, `0x8.0x8.0x8.0x8`, and `999.999.999.999`).

### Changed

- `check_subdomain_takeover` now runs known subdomain probe flow in parallel to reduce worst-case `scan_domain` latency.
- Provider signature loading now uses a short-lived in-isolate cache (5 minutes) when `PROVIDER_SIGNATURES_URL` is configured.
- `check_spf` now performs RFC-aware DNS lookup budget analysis with explicit near-limit signaling at 9/10 lookups.
- `check_dkim` now probes an expanded set of common provider selectors (`selector`, `s1024`, `s2048`, `amazonses`, `mandrill`, `mailjet`, `zoho`) for better detection depth.
- `check_dkim` now validates RSA key strength using base64 length heuristic (512/1024/2048/4096-bit detection) with critical/high/medium severity based on estimated bits.
- `check_dkim` now validates presence of `v=DKIM1` tag (medium severity if missing).
- `check_dmarc` now validates `sp` strictness against parent `p` policy, validates `fo` options, and validates `pct` range handling.
- `check_dmarc` now validates `rua=` and `ruf=` URI formats (must use `mailto:` scheme with valid email).
- `check_dmarc` now checks `adkim=` and `aspf=` alignment modes with low-severity warnings for relaxed alignment (default).
- `check_dmarc` "properly configured" info finding now displays even with low-severity alignment warnings.

### Added

- Provider signature cache behavior tests in `test/provider-signatures.spec.ts`.
- A dedicated `scan_domain` latency troubleshooting section in `docs/troubleshooting.md`.
- SPF regression test for lookup-budget near-limit warning behavior in `test/check-spf.spec.ts`.
- DMARC regression tests for `sp` downgrade detection, `fo` validation, and invalid `pct` handling in `test/check-dmarc.spec.ts`.
- DKIM RSA key strength validation tests covering all severity levels (critical, high, medium, info) in `test/check-dkim.spec.ts`.
- DKIM `v=` tag validation test in `test/check-dkim.spec.ts`.
- DMARC URI validation tests for `rua=` and `ruf=` tags in `test/check-dmarc.spec.ts`.
- DMARC third-party aggregator detection (dmarcian, valimail, agari, returnpath, postmarkapp, dmarcanalyzer, mimecast, proofpoint, 250ok, easydmarc).
- DMARC alignment mode validation tests for `adkim=` and `aspf=` tags in `test/check-dmarc.spec.ts`.
- 18 new DMARC test cases and 5 new DKIM test cases.
- Rate limiter regression test for concurrent KV requests (`test/rate-limiter.spec.ts`).
- Session creation limiter tests in `test/session.spec.ts`.
- Initialize throttling integration test in `test/index.spec.ts`.
- `tools/call` alias support for `scan` -> `scan_domain`.
- Alias coverage tests in `test/handlers-tools.spec.ts` and `test/index.spec.ts`.
- Domain-validation regressions for alternate IPv4 host literals in `test/sanitize.spec.ts`.
- `tools/call` integration coverage for short-form and octal loopback rejection in `test/index.spec.ts`.

## [1.0.2] - 2026-03-04

### Removed

- `upgrade_cta` from scan output — conversion hook belongs in README, not tool output

### Added

- HSTS header validation and HTTP→HTTPS redirect check in `check_ssl`
- Null MX (RFC 7505), IP address detection, redundancy check in `check_mx`
- SSL and MX explanation entries for `explain_finding`

### Changed

- `explain_finding` status enum expanded to include all severity levels (critical, high, medium, low, info)
- "No MX records found" severity from `high` to `medium`
- `CATEGORY_DEFAULTS` renamed to `CATEGORY_DISPLAY_WEIGHTS` for clarity

### Fixed

- CHANGELOG rate limit typo (50 → 100 req/hr)
- Static resources updated to reflect 10 checks (was "8 category checks")

## [1.0.0] - 2026-02-24

### Added

- 12 MCP tools: `scan_domain`, `check_spf`, `check_dmarc`, `check_dkim`, `check_mx`, `check_ssl`, `check_dnssec`, `check_mta_sts`, `check_ns`, `check_caa`, `check_subdomain_takeover`, `explain_finding`
- 3 static MCP resources: security checks guide, scoring methodology, DNS record types
- MCP Streamable HTTP transport (JSON-RPC 2.0) with SSE support
- Weighted scoring engine aligned with BLACKVEIL scanner (50 checks, 8 categories)
- Email authentication bonus (up to 8 points) when SPF + DKIM + DMARC all pass
- DNS-over-HTTPS via Cloudflare DoH — no direct DNS resolution
- KV-backed per-IP rate limiting (10 req/min, 100 req/hr) with in-memory fallback
- KV-backed scan result cache (5-min TTL) with in-memory fallback
- Per-check caching in `tools/call` handler
- Optional bearer token authentication (open mode when `BV_API_KEY` is empty)
- Constant-time token comparison for auth
- SSRF protection: blocks private IPs, reserved TLDs, DNS rebinding services
- Input validation per RFC 1035 (domain length, label rules)
- Error sanitization — only known validation errors surface to clients
- Request body size limit (10 KB)
- Session management with cryptographic session IDs
- Health endpoint at `/health`
- Landing page at `/`
- 245+ tests with ~95% line coverage
- CI/CD via GitHub Actions (test on PR, auto-deploy on push to main)
- Smithery marketplace manifest
- CLAUDE.md agent documentation

### Security

- IP sourcing uses only `cf-connecting-ip` — never `x-forwarded-for`
- Auth uses constant-time XOR comparison to prevent timing side-channel attacks
