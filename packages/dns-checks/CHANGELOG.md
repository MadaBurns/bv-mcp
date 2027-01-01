# Changelog

All notable changes to `@blackveil/dns-checks` are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/), and this package adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.23.1]

### Fixed

- `parseWhoisResponse` reads more registry answers for an unregistered name as not found: "no match found for", "nothing found", "the domain has not been registered" and a whole line `Status: AVAILABLE`. Known phrases behind a `%` or `#` comment mark count too. These answers were reported as a failed lookup.
- `parseWhoisResponse` no longer reads a record that has a creation or expiry date as not found when a line of its terms starts with one of these phrases.
- `parseWhoisResponse` no longer slows down on a reply made of tens of thousands of line breaks.

## [2.23.0]

This is scoring model 2.18.0. Scores move in both directions. The numbers are the `ssl` score with no other finding, taken from one table of made-up answers run through 2.22.0 and this version. "Left out" means that the category is excluded, which can move the overall score either way.

### Fixed

- `checkSSL` follows a redirect to another HTTPS address also when the first answer carries HSTS. A later step to `http://` raises the critical "HTTPS redirects to HTTP" finding: 100 to 60. The HSTS header of the first answer is still the one that is graded. When the third fetched answer points to `http://`, that is reported without another request: 100 to 60, or from left out to 45 when no answer carried HSTS.
- Every redirect target is read the same way, at the first step and later. A target in capitals (`HTTP://`) is the same drop: 100 to 60 at the first step when that answer carried HSTS. A drop to `http://` on any port is critical, and the redirect target is never contacted. The separate check of the plain address still contacts port 80 of the domain itself. An HTTPS target on a port other than 443 is not contacted either and counts as an end that was not seen (`redirectOutcome: 'nonstandard_port'`). Without HSTS on the first answer, such a site is left out, where it scored 100, 85 or 45.
- When a redirect cannot be followed to its end, `checkSSL` adds the `info` finding "HTTPS redirect chain not assessable" with `metadata.inconclusive: true`. When the first answer carried HSTS the score stands, and `verdict` is `not_assessed` when nothing else was found. The result is `partial` when the cause may pass, such as a failed request. Without HSTS on the first answer the category is left out, as before.
- Only 301, 302, 303, 307 and 308 are redirects, as in browsers. A 300, 305 or 306 is a page. On the HTTPS address with an `http://` target: 60 to 100 with HSTS, 45 to 85 without. On the HTTPS address without HSTS, with a target that has it: 100 to 85. At the end of a redirect, without HSTS on the first answer: 45 to 85 with an `http://` target, 100 to 85 with a target that has HSTS. On the plain address with an `https://` target: 100 to 85.
- A 304 shows no page and is no redirect. The category is left out when the HTTPS address answers 304 (it scored 100, 85, 60 or 45), and when a redirect ends in 304 without HSTS on the first answer (100, 85 or 45). On the plain address it is not assessed: 85 to 100, except with an `https://` target, which already scored 100.
- A 405 to the HEAD request shows no page. On the plain address it is not assessed: 85 to 100. When a redirect ends in 405 without HSTS on the first answer, the category is left out (it scored 100 or 85).
- A plain address that redirects to `HTTPS://` in capitals is a good redirect: 85 to 100.
- `checkSSL` returns the `info` finding "HTTP to HTTPS redirect not assessed" when the plain address does not answer, or answers 202, 204, 205, 304, 401, 403, 405, 429 or 5xx. It says that HTTPS was measured. It carries `metadata.inconclusive: true` and an `errorKind`: `no_content` or `blocked_probe` with `metadata.status`, or `timeout`, `transport_error` or `robots_disallowed`. Except for the 304 and 405 cases above, the score does not change, but `verdict` is `not_assessed` instead of `clean` when nothing else was found.
- The detail of "HTTPS redirects to HTTP" no longer says that traffic is exposed to interception. It names the risk for software that follows the address as written, because a browser that knows the site's HSTS may upgrade it.

Following the redirect costs up to three more HEAD requests, plus up to three `robots.txt` lookups when the caller uses `withRobotsGate`, for a site whose first answer carries HSTS. The time limit is unchanged. The affected population has not been measured.

## [2.22.0]

This is scoring model 2.17.0. Scores move in both directions.

### Fixed

- The takeover check credits an Azure ownership record only for App Service, and only when `asuid.<name>` holds a verification ID of 64 hexadecimal digits. Microsoft documents that protection for App Service alone; `apimuid` belongs to API Management's managed certificate. A dead API Management name goes from 95 to 75, as does an App Service name with other text there, such as a wildcard's SPF record. A dead Container Apps name goes from 95 to 75, or to 85 when its environment ID is assigned by Azure.
- An App Service site that resolves and answers 403 with "This web app is stopped" is reported as an `info` finding, "Stopped Azure site", and no longer as a high takeover signal. One such name goes from 75 to 100. The page title "Web App - Unavailable" is no longer a sign of a deleted site. A deleted site whose name does not resolve stays high, and so does "404 Web Site not found".
- An error text whose host name contains "altname", such as a blocked private address of `www.altname-shop.example`, is no longer read as a certificate mismatch (75 to 100). Real mismatches stay high.
- `checkSPF` marks its result `partial` when the lookup of an include or redirect did not complete, and lists the names in `metadata.unreadableTargets`, also beside other findings. The score does not change, because the domain's own record was read. A consumer that caches only complete results no longer keeps such an answer.
- `checkSPF` reports a `critical` finding, "Permissive SPF: every IPv4 address" or "Permissive SPF: every IPv6 address", when the address terms of the record cover every address of a family. It carries `metadata.allowsAnySender: true`, as "Permissive SPF: +all" does. The terms are `ip4:` and `ip6:` ranges, alone or together (two `/1` halves, for example), and `a` and `mx` with a prefix length of zero, in the domain's own record or in one it includes or redirects to, at any depth it reads. One family is enough, because a sender picks which to connect over.
- Without other findings, such a record scores 60, as a direct `+all` does. One that is open over both IPv4 and IPv6 scores 35, because the IPv6 range keeps its own finding. Before, `ip4:0.0.0.0/0` and `ip6:::/0` in the domain's own record scored 75, and two halves scored 50, each with "Overly broad IP range" findings. Those findings are no longer added for the ranges the new finding reports. Some records score higher than before, because one critical finding replaces several: two halves (50 to 60), four quarters (0 to 60), and a full range before `?all` (35 to 60). `a/0`, `mx/0` and any of these behind an include or redirect scored 100 with no finding.

### Added

- `findOpenSpf` returns the names that lead to the open record and what in it is open. `findOpenSpfPath` keeps returning the names, now also for address ranges.

An `a` or `mx` term counts only when its name, or for `mx` one of its mail hosts, was seen to have an address of that family. That costs address lookups, at most ten for a record, and none for a record without such a term. A term whose lookup was not answered is not counted, and the result is `partial`.

Limits: some records that are open, or nearly so, still score 100. They are an include that covers all public IPv4 space but leaves out the multicast and reserved block (first number 224 and up), a `?ip4:` range in front of an include that is open, `a:%{d}/0`, and two `a:` terms with `/1` that together cover everything.

A range after a term with `-`, `~` or `?` in front is not counted, because that term can refuse some servers first. Ranges that leave out any address, a reserved one included, are not reported as covering every address. An `a` or `mx` term with a prefix length of 1 or more is not added to other ranges, and one whose name holds a macro is stepped over.

The affected population has not been measured.

## [2.21.2]

### Fixed

- DMARC findings now identify missing records and policies set to `none` in `metadata.dmarcWeakness` so consumers can recognize them after wording changes. Scores are unchanged.

## [2.21.1]

### Fixed

- Direct calls to `probeAllIncludes` now check at most 15 domains in insertion order, matching the existing SPF walk limit.

## [2.21.0]

### Added

- The SPF parity corpus now covers an open include, an open redirect, a malformed target and a neutral redirect. Scoring model 2.16.0 is unchanged.

## [2.20.0]

This is scoring model 2.16.0.

### Added

- The critical "Permissive SPF: +all" finding carries `metadata.allowsAnySender: true`, when every server passes SPF, through the domain's own `+all` or bare `all` or through an include or redirect. `?all`, which shares the title prefix and severity, does not carry it. Neither does a `+all` that receivers do not reach, such as one beside a second SPF record, a syntax error or an include without SPF; that finding stays critical. `spfAllowsAnySender(result)` is exported to read it. The result's `metadata.spfAll` is still the term the domain publishes itself.
- `findOpenSpfPath` and `observeSpfRecord`, the rule behind that finding, are exported for callers that read the records themselves.

### Fixed

- `checkSPF` reports a `critical` "Permissive SPF: +all" finding when an `include:` or `redirect=` leads to a record that lets every server send, at any depth it reads. It carries the same metadata as the finding for a domain's own `+all`, and its detail names the records on the way. Before, an include raised nothing and scored 100, and a redirect raised a `low` finding and scored 100. Without other findings, each now scores 60, as a direct `+all` does.
- The low "SPF redirect target allows any sender: +all" finding is no longer added beside it. The `?all` form of that finding is unchanged.
- An include or redirect target whose record starts with a space counts as having no SPF, as RFC 7208 says.
- The low "SPF syntax error" finding, which changes no score, now also covers a domain that does not end in a dot and a name (`a:192.0.2.1`, `include:mailhost`), a malformed macro, an unknown mechanism that holds a macro, an `ip4:` or `ip6:` term with a macro, a leading zero in an `ip4:` octet or in an `ip4:` or `ip6:` prefix length, and a character outside visible ASCII, such as a tab or a no-break space between terms. `findSpfSyntaxErrors` returns these terms too.

The reading follows RFC 7208. An include with `-`, `~` or `?` in front, a redirect beside an `all`, and anything after a matching `all` let nobody in. The same holds where a receiver would return PermError first: a syntax error, two SPF records at one name, an include or redirect target without SPF, or an eleventh lookup. A lookup that was not answered raises no such finding by itself. When a plain include could not be read and a later include or redirect was read and lets every server send, the finding is still raised, because a working rule at the unread name could only let a server in or be stepped over, unless its own lookups pass the limit of ten. When the unread include has `-`, `~` or `?` in front, it is not raised, because that include could refuse the server first. No lookup was added.

Limits: an include whose name holds a macro is stepped over like one that could not be read. An `ip4:0.0.0.0/0` inside an included record is not covered. The limit on lookups that return nothing is not modelled for `a`, `mx` and `exists`. An open include is missed when the names read before it use up the ten lookups, even where a receiver would stop reading those names sooner; the "Too many DNS lookups" finding still appears.

The affected population has not been measured.

## [2.19.0]

This is scoring model 2.15.0.

### Fixed

- `checkHTTPSecurity` is not assessed (`checkStatus: 'error'`) when a site redirects and the page it leads to refuses both HEAD and GET. Before, the refusal page's own headers were graded: a strict one passed, and a bare one scored 45 with missing-header findings.
- After HEAD is refused with 403 or 405, the GET retry keeps using GET through redirects. Before, it went back to HEAD, so a site that refuses only HEAD was refused again and its real page was never read. If a GET after a redirect then fails to load, the check is not assessed and `partial`.
- The bodies of GET retries are always released.

Scores can move. An affected site that refuses GET too no longer has an `http_security` result. In one run on 25 December 2026 from a single home network, 33 of the 139 results that dns-checks 2.11.0 graded, out of 174 well-known sites, came from a refusal page. The affected share of other domains, or from other networks, has not been measured.

## [2.18.0]

This is scoring model 2.14.0. It brings the DKIM key-size change of dns-checks 2.12.1 (scoring model 2.7.1) to the current package. The code that handles failed lookups is that of dns-checks 2.17.0. A score given below for one key is for a domain with that key only and no other finding.

### Fixed

- `checkDKIM` and `analyzeKeyStrength` read the exact RSA key size from the key, in either public key encoding. Before, a key of 1816 to 2047 bits (1992 to 2047 in the bare PKCS#1 encoding) was reported as 2048 bits and raised no finding, and a key of 656 to 1023 bits (816 to 1023) was reported as 1024. These ranges are for the usual exponent, 65537. The first now scores 85 instead of 100 and the second 60 instead of 85. A single complete key of any other size from 256 to 16384 bits scores as before.
- A key without one of the five standard headers is a `high` "Malformed DKIM key" finding when its text ends before its modulus does. Before, it was scored on the length of its text. It now scores 75, where it scored 100, 85 or 60. On its own, a fragment too short to show its size is scored as before. Keys with a standard header keep the existing 70% rule.
- An RSA key that declares more than 16384 bits is a `high` "Malformed DKIM key" finding that says the key could not be read. The declared size is not printed, and `metadata.dkimKeys` lists it as `unparseable-key`. It scores 75, where it scored 100, 85 or 60.

### Changed

- When keys are found at more than one probed selector, short keys are grouped by severity and title instead of by size, and each group is penalized once. The smallest key is kept. The note's title is unchanged and its text now says so. `metadata.dkimKeys` still lists every key. As before, keys at one selector are not grouped when no other selector has a DKIM record, and malformed keys are never grouped.
- With several keys, a score can fall, rise or stay the same. Measured against dns-checks 2.17.0, in the usual encoding:
  - One key at each of two selectors: 1024 and 2047 bits, 85 to 70. 1023 and 1024 bits, 85 to 45. 512 and 1023 bits, 45 to 60. 1536 and 2047 bits, 85 before and after.
  - Two records at one selector: 1023 and 1024 bits, 65 to 40. 2044 and 2046 bits, 95 to 65.
- When the wildcard DKIM lookups fail, a result can be scored and `partial` where it was not assessed, because the key now raises a finding. With one key, it can now score 85 for a key of 1816 to 2047 bits (1992 to 2047 in the bare PKCS#1 encoding), and 75 for a key of 350 characters or more that is now reported as malformed.

The affected population has not been measured.

## [2.17.0]

### Added

- `KNOWN_SUBDOMAINS`, the names every default takeover sweep covers, is exported.

### Fixed

- `checkDKIM` is not assessed (`checkStatus: 'error'`, `partial: true`) when any selector lookup failed and no working key was seen, revoked keys included. With a working key, the score is unchanged, an info finding names the unanswered selectors and the result is `partial`.
- `checkDANE` and `checkDANEHTTPS` treat a DNSSEC (AD) lookup answered with SERVFAIL or REFUSED as not determined, as a lookup that throws already was.
- `checkDANE` says when the TLSA lookup of some mail servers failed, and the result is `partial`.
- `checkSubdomainTakeover` treats an alias target whose A lookup is answered with SERVFAIL or REFUSED as not checked rather than dangling.
- Each of these lookups is asked once more after an unanswered response code that came within half a second. The second try passes the new query option `fresh: true`, so an adapter can skip an HTTP cache. Retrying a thrown lookup stays the job of the injected query function.

This is scoring model 2.12.0. The affected population has not been measured.

## [2.16.0]

### Added

- `checkSubdomainTakeover` takes `lookupsBoundedByCaller`, for callers whose query functions already limit how many lookups run at once.
- `parseNsec3Param` and `auditNsec3Params` are exported.

### Fixed

- `checkSubdomainTakeover` runs at most six lookups at a time, unless `lookupsBoundedByCaller` is set.
- A name whose CNAME lookup answers SERVFAIL or REFUSED counts as not checked, as a lookup that throws already did. When no name could be checked, the category is not assessed instead of 100. A partly unanswered sweep keeps its score. This is scoring model 2.11.0. The affected population has not been measured.
- The finding for an MTA-STS `max_age` over one year says it is above the RFC 8461 maximum.

## [2.15.0]

Version 2.14.0 was not released.

### Added

- The SDK exports `findSpfSyntaxErrors` and `checkBroadIpRanges`, so a caller can check an SPF record without a lookup.

### Fixed

- `checkNS` looks for an IPv6 address before it says a name without NS records does not resolve. If an address lookup fails, the result is not assessed.
- `checkCAA` is not assessed when a parent lookup failed and no other parent publishes CAA.
- `checkSubdomailing` and the DMARC report authorisation treat SERVFAIL and REFUSED as "not checked", not as an empty answer.
- `checkSPF` names syntax errors, include and redirect targets without SPF, and a redirect to a record that refuses nobody. These are `low` findings with no penalty. When the record has no other finding, the detail names a target that could not be read.
- `checkHTTPSecurity` says "HTTP security headers well configured" only when scripts are restricted, framing is blocked and `X-Content-Type-Options` is `nosniff`. Otherwise an `info` finding, "HTTP security headers present but protection is incomplete", names what is missing.
- The finding for a short HSTS lifetime says that HSTS is switched off when `max-age` is 0.

This is scoring model 2.10.0. Names whose lookups fail, and names without NS records that resolve over IPv6 only, can score higher or lower. The affected population has not been measured.

## [2.13.1]

### Fixed

- The MX, DANE and PTR checks look up at most 30 mail hosts per domain. A longer list is reported in an `info` finding and the result has `partial: true`. Domains with 30 or fewer hosts are unaffected.
- Report addresses in DMARC and TLS-RPT records, `srcset` lists and unknown CSP directives are read in time proportional to their length. Verdicts on well-formed input are unchanged. CSP spelling hints cover the first 25 unknown directives.
- Finding titles are cleaned like finding details, and both lose invisible tag characters and variation selectors. Values taken from security.txt are cleaned as well.

### Added

- `MAX_MX_HOSTS_PROBED`, `capMxHosts` and `getMxHostsCutFinding` are exported for callers that look up mail hosts themselves.

## [2.13.0]

### Fixed

- `checkDKIM` sends a second made-up selector lookup when the first fails, when the resolver cannot answer it, or when it is still running at half of the check's `timeout`. The first readable answer counts. One failed lookup no longer turns a wildcard `*._domainkey` revocation beside a real key into one "Revoked DKIM key" finding per probed selector. The second lookup asks for a different name, so a resolver that caches a failed answer is asked again. When neither lookup has given a readable answer, the check stops waiting for them at 99% of the timeout. No lookup is added when the first is answered before halfway.
- If neither lookup can be read and the key that was found has no fault, the `dkim` result is not assessed: `checkStatus: 'error'`, `verdict: 'not_assessed'`, `score: 0`, `passed: false`, `partial: true`, `controlPresent: true` and an `info` finding, "DKIM not assessed — wildcard record could not be read". Scoring excludes the category. Before, the category scored 0 as a completed check in the test case. `metadata.dkimKeys` lists the key that was read.
- If neither can be read and a fault was read in a published key, such as a weak or truncated one, the check completes. If the domain has a wildcard, that finding and its score are the same as when the lookup works. The selectors that only read as revoked are left out, and an `info` finding, "Wildcard DKIM record could not be read", says how many. The result has `partial: true`.
- If neither can be read and no working key was found, the verdict, severity and score are unchanged. The result gains the same `info` finding and `partial: true`.
- The last three apply only when a wildcard could be behind the revoked selectors, meaning at least as many selectors read as revoked as answered empty. A domain with a few revoked selectors of its own keeps its findings and score when most selector lookups were answered. When nearly all of them fail as well, those revoked selectors can be left out and the category score can be higher than it should be. This is scoring model 2.8.0. The affected population has not been measured.

## [2.12.0]

### Fixed

- `checkDKIM` reports a wildcard `*._domainkey` record with an empty `p=` as one record instead of one revoked key per probed selector. When probing selectors it sends one extra TXT query for a made-up name that only a wildcard can answer. Explicit-selector calls send no extra query. If that query fails or returns nothing, the result is unchanged.
- With a real key beside the wildcard, the per-selector "Revoked DKIM key" findings (`medium`) become one `info` finding, "Wildcard DKIM revocation record". The `dkim` category score rises for these domains (0 to 100 in the test case, a strong key at one selector). This is scoring model 2.7.0. The change only removes or merges revoked-key findings, and no `dkim` category score fell in the cases tested. Overall scan scores were not compared. The affected population has not been measured.
- With no working key, the finding keeps its title "DKIM keys revoked", its `high` severity and its score, and only the detail changes. If just one selector probe answered, the title was "Revoked DKIM key: <selector>" before and is "DKIM keys revoked" now, at the same severity and score.
- The result carries `metadata.wildcardRevocation: true` in both cases. Collapsed selectors are left out of `metadata.dkimKeys` and `selectorsFound`, so `dkimKeys` is absent when nothing else was published.
- A selector that publishes its own `v=DKIM1; p=` record looks the same as the wildcard answering, so it is collapsed too and no longer gets its own "Revoked DKIM key" finding. A single TXT answer cannot tell the two apart, and both mean the same thing to a verifier.

## [2.11.0]

### Added

- The SDK exports `isDmarcRecord` to identify DNS TXT records that begin with a supported DMARC version tag.

### Fixed

- DMARC finding details distinguish policy requests from actual delivery, avoid inferring report receipt from DNS and explain test mode and the obsolete percentage tag. These wording changes preserve finding titles and severity.
- DMARC discovery accepts spaces and tabs around `=` and either case for the tag name. It requires the exact value `DMARC1` under [RFC 9989 §4.8](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.8). Records containing `v=dmarc1` or `v=DMARC10` no longer mask a valid policy at the same name or stop a parent lookup.
- SPF context and BIMI require exactly one applicable DMARC record. Multiple records leave no valid policy, regardless of answer order. BIMI reads the parsed `p` tag, so it accepts `p = reject` and ignores unrelated tags such as `x-p=reject`.
- Organizational-domain discovery uses the same version check. Scoring model 2.6.0 can raise or lower scores for affected domains. The population impact has not been measured.

## [2.10.1]

### Changed

- Clarified when to install the SDK or the MCP server and CLI. The README now explains which checks affect grades. Check behavior and scoring are unchanged.

## [2.10.0]

### Added

- Every `CheckResult` carries a `verdict` of `clean`, `findings` or `not_assessed`, derived from the completion status and the findings only. `passed` and the score rule are unchanged. The `check_*` headline opens with the verdict.
- The subdomain takeover check accepts names found in the certificate index in addition to its built-in names, and a clean result says how many names were checked and where they came from.
- The takeover check covers Salesforce Sites and ARIS cloud aliases, Traffic Manager names that do not answer, and Azure aliases whose owner published a verification record. Targets under suffixes that answer made-up names or return empty answers are reported as not assessed by DNS instead of dangling.
- The package and parity corpus versions advance to `2.10.0`. No `*_PARITY_FIXTURES` expected score changed.

## [2.9.1] - 2026-12-04

### Changed

- Emit declarations with TypeScript 7. The package and parity corpus versions advance to `2.9.1`. Scoring behavior and fixture expectations are unchanged.

## [2.9.0]

### Added (no score, severity, finding text or check status moves)

- `checkDKIM` now publishes the key type and size of every key record it finds, healthy ones included, at `result.metadata.dkimKeys`: one entry per record, `{ selector, status: 'assessed', keyType: 'rsa' | 'ed25519', bits }`. Before, a size appeared only inside a weak or unusual key's finding. Ed25519 reads 256 bits by construction; an RSA record with no `k=` tag reads as RSA, the RFC 6376 default.
- A record whose key cannot be measured gets `{ selector, status: 'not-assessed', reason }` with no `bits` at all, so it can never be read as a small key. Reasons: `revoked` (empty `p=`), `no-key-material` (no `p=` tag), `unknown-key-type` (a `k=` other than `rsa` or `ed25519`), `truncated-key` (the key is cut short in DNS) and `unparseable-key`.
- The field is optional and absent when no key record was found. Nothing in scoring reads it. The types are `DkimKeyInventoryEntry` and `DkimKeyNotAssessedReason`.
- No `*_PARITY_FIXTURES` expected score changed. `PARITY_CORPUS_VERSION` is `2.9.0`.

## [2.8.0]

### Changed (scoring model 2.4.0: `dane_https` moves up for domains with no web address)

- `checkDANEHTTPS` no longer sends the TLSA lookup at `_443._tcp.<domain>` when the domain has no web address. The raw A lookup the check already makes must conclude (NOERROR or NXDOMAIN) with no A record, and one AAAA lookup must conclude with no AAAA record. The result is then a completed `info` finding, "DANE for HTTPS not applicable (no web address)", which says the TLSA lookup was not made; the score is 100 and `recordPresent` is undefined. It replaces "No DANE TLSA for HTTPS" (`low`, 95), so `dane_https` moves 95 → 100 for these domains. Some parked-domain nameservers never answer TLSA, and the check used to wait for them until the scan deadline.
- Anything short of a concluded answer keeps the TLSA lookup and today's result: a thrown A or AAAA lookup, a SERVFAIL or REFUSED answer, a response with no `Status`, a domain with an A or AAAA record, or no `rawQueryDNS` at all. A consumer whose `rawQueryDNS` does not return `Status` sees no change.
- `checkDNSSEC` no longer sends the NSEC3PARAM lookup when the DNSKEY and DS record sets are both empty. It is still sent when either returned a record. Findings and score are unchanged ("DNSSEC not enabled", 60).
- No `*_PARITY_FIXTURES` expected score changed: the DANE-HTTPS fixtures supply no `Status`, so they keep sending the TLSA lookup. `PARITY_CORPUS_VERSION` is `2.8.0`.

## [2.7.0]

### Changed (no score, severity, `passed` or grade moves; #1481)

- The scoring contract (`SCORING_CONTRACT`, schema version 2) now also carries `tierSplit`, `thresholds`, the 9-band `grades` table and `categoryTiers`, so a change to any of them changes the canonical contract hash. `gradeThresholds` stays and is the NIST display scale. The contract is a deep-frozen copy and no longer shares objects with the live weight tables.
- The build shares code between entry points (`splitting: true`): `@blackveil/dns-checks` and `@blackveil/dns-checks/scoring` now use one `CATEGORY_TIERS` object. The tarball adds shared `dist/chunk-*.js` files; the exports map is unchanged.
- `parseScoringConfig` warns when `tierSplit.hardening` is above 0, because no category belongs to the hardening tier.
- `detectDomainContext` accepts an optional config so its `weights` follow `profileWeights`.
- Deprecated, not removed: `computeScanScore` without a context, `scoringPolicyVersion`, `CATEGORY_DISPLAY_WEIGHTS` (with `CORE_WEIGHTS`, `PROTECTIVE_WEIGHTS`, `providerDkimConfidence`) and `GenericScanScore.providerModifier`.
- Scoring comments and the README now state the shipped defaults and check counts. `PARITY_CORPUS_VERSION` is `2.7.0`; no `*_PARITY_FIXTURES` expected score changed.

## [2.6.0]

### Added (observational; no score, severity, `passed` or grade moves)

- The `dmarc` check result's `metadata` now carries `dmarcRecord` (the record text that was evaluated, which may be the organisational domain's record found by the tree walk), `dmarcRuaUris` and `dmarcRufUris` (the aggregate and failure report URIs as arrays). Someone moving a domain to enforcement, or keeping evidence, no longer has to look the record up again.
- The values are controlled by the scanned domain's owner and result-level metadata is not passed through the finding sanitiser, so each string goes through `sanitizeMetadataString`. The record is capped at 512 characters, each list at 10 entries and each entry at 256 characters.
- The keys are absent when no record exists, and when more than one DMARC record is published (no single record was evaluated). Scoring does not read them. `PARITY_CORPUS_VERSION` is `2.6.0`; no `*_PARITY_FIXTURES` expected score changed.

## [2.5.0]

### Changed (non-scoring; no score moves)

- `web_content` no longer reports a missing integrity hash as fixable when the provider cannot be pinned. Cross-origin resources from `static.cloudflareinsights.com` (Cloudflare Web Analytics), `challenges.cloudflare.com` (Cloudflare Turnstile), `googletagmanager.com` and `google-analytics.com`, or a subdomain of one of those hosts, now produce one `info` finding, "Cross-origin resource from a provider that does not support SRI", instead of the `low` "Cross-origin resource without Subresource Integrity". These providers change the file at the same URL, so a hash would break the page. The new finding names each provider and its reason in `metadata.providers`, and it states the remaining risk.
- Hosts match exactly or as a subdomain of a listed host, never by substring. A look-alike host, or another host of the same provider such as `cdnjs.cloudflare.com`, keeps the `low` finding.
- `web_content` has importance 0 in every profile and is excluded from scoring, so no overall score or grade moves. A consumer that matches on the old title will no longer see these hosts under it. No `*_PARITY_FIXTURES` expected score changed. `PARITY_CORPUS_VERSION` is `2.5.0`.

## [2.4.0]

### Added (no check changes; a consumer that starts calling it can move scores)

- `applySilentDomainDkimApplicability(results)` on the `@blackveil/dns-checks/scoring` subpath. For a domain with no inbound mail (no MX or an RFC 7505 null MX) and an SPF policy that authorizes no sender, it restates the DKIM findings "DKIM keys revoked", "Revoked DKIM key: …" and "DKIM key record has no public key: …" from `high` or `critical` to `info`, appends the reason to the detail, and retracts a declared `missingControl`. Revoking every key is the correct posture for a domain that neither sends nor receives mail. A usable key, even a weak one, keeps its rating. A result set that does not establish both conditions is returned unchanged, and a DKIM result that did not complete is returned as the same object.
- The rule was previously applied only by the hosted scanner's server layer (scoring model 1.42.0), so a consumer of the package alone reported the same domain with a high-severity DKIM finding. The hosted scanner now calls this function, so its output is unchanged.
- Call it on a scan's check results before `computeProfileAwareScanScore`. It rebuilds the `dkim` result from the adjusted findings, so that category's score and `passed` move with the severities. Under a profile that gives DKIM a nonzero weight (`non_mail` carries a small one) the overall score can rise; under `web_only` DKIM has zero weight and the overall score does not move.
- `mxDeclaresNoInboundMail(mxResult)` and `notApplicableMetadata(finding)` are exported from the same subpath. They are the predicate and the helper the rule uses, moved from the server layer so both sides share one implementation.
- No check function changed and no `*_PARITY_FIXTURES` expected score changed. `PARITY_CORPUS_VERSION` is `2.4.0`.

## [2.3.0]

### Changed (moves scores up; scoring model 2.3.0)

- The DMARC finding "No forensic reporting configured (ruf= absent)" is `info` instead of `low`. It is still reported when `rua=` is published and `ruf=` is not, with the same title, but it no longer deducts 5 points from the `dmarc` category. A forensic address is optional and a sender may decline it for privacy.
- The DMARC finding "Limited DMARC failure reporting coverage" (`fo=0`) is `info` when the record publishes no `ruf=` address, because the tag then has no effect. It stays `low` when a `ruf=` address is published. The title is unchanged.
- Six `DMARC_PARITY_FIXTURES` expected scores rise by 5. `PARITY_CORPUS_VERSION` is `2.3.0`.
- Unchanged: "No aggregate reporting" (`rua=` absent) stays `medium`, and so do the invalid `ruf=` address and invalid `fo=` findings.

## [2.2.0]

### Fixed (can move scores; scoring model 2.2.0)

- `checkDANEHTTPS` and `checkSVCBHTTPS` read a SERVFAIL or REFUSED answer for the TLSA / HTTPS lookup as "record absent" ("No DANE TLSA for HTTPS", "No HTTPS record found"), because a DoH resolver answers HTTP 200 for those and only the response code differs. They now use the rcode channel (`queryWithRcode`, `buildRcodeAbstentionResult`) and abstain: `checkStatus: 'error'`, an `inconclusive` finding with `errorKind: 'dns_error'`, never `missingControl`, so the scoring engine excludes the category. A NOERROR-empty or NXDOMAIN answer keeps its finding and score exactly. A thrown lookup already abstained and is unchanged.
- `checkBIMI` reads the `_dmarc` prerequisite lookup three-state. An unanswered lookup was treated as "DMARC not enforcing", which reported a published BIMI record as "BIMI record ineffective (DMARC not enforcing)" (`medium`, `missingControl`). It now reports an info finding "BIMI DMARC prerequisite not determined" with `inconclusive` and `errorKind: 'dns_error'` and leaves `controlPresent` undefined; an absent BIMI record no longer asserts DMARC state in that case. Answered `_dmarc` lookups behave as before.
- Checked and left unchanged: the DKIM CNAME-chain follow (`checkDKIM`) only attributes a selector to a SaaS provider after the TXT lookup has already found the key, so a failed CNAME hop cannot turn a present key into an absent one.
- `http_security` (dns-checks 2.1.1) now counts toward scoring model 2.2.0: an HTTP status 0 or 5xx answer is unmeasured and excluded, where it was scored before 2.1.1.
- The Worker-side PTR check (`src/tools/check-ptr.ts`, not part of this package) abstains for an unanswered MX lookup and for an unanswered A lookup of every mail host instead of reporting "no inbound mail" / "Mail server IPs unresolved". The corpus frequency of these cases is not measured.

## [2.1.1]

### Fixed (can move scores; scoring model unchanged at 2.1.0)

- `checkHTTPSecurity` treats an HTTP server error (status 0 or 5xx, on the first request or on the GET fallback) as unmeasured: the finding carries `inconclusive: true`, `errorKind: 'http_server_error'` and `httpStatus`, and the result is marked so the scoring engine excludes the category. Previously the answer was scored although no header evidence was available. The robots.txt skip remains a separate voluntary abstention.

## [2.1.0]

### Fixed (can move scores; scoring model 2.1.0)

- `checkSPF` resolves the DMARC context for its trust-surface findings with the same parent walk `checkDMARC` uses. A subdomain without its own `_dmarc` record inherits the parent's `sp=` (else `p=`), so an enforcing inherited policy no longer reads as "no DMARC record". A failed DMARC lookup (SERVFAIL, REFUSED or a thrown error) is unmeasured, not missing.
- SPF lookup counting ignores `redirect=` when the record has an `all` mechanism, and does not follow it.
- `checkTLSRPT` selects `v=TLSRPTv1` records individually instead of concatenating every TXT record at `_smtp._tls`. More than one TLS-RPT record yields only the multiple-records finding.
- RSA DKIM key-size estimation recognises 3072-bit keys; they were reported as 4096-bit.

## [2.0.0]

### Changed (breaking: score semantics)

- Scoring model 2.0.0. The default `tierSplit` is `{ core: 75, protective: 25, hardening: 0 }`. The hardening tier is empty; its binary pass-rate pool is removed.
- Former hardening categories (`dane`, `ptr`, `bimi`, `tlsrpt`, `txt_hygiene`, `mx_reputation`, `srv`, `zone_hygiene`, `brand_discovery`, `dnskey_strength`) are protective-tier categories with explicit per-profile importances in `PROFILE_WEIGHTS`. `tlsrpt` and `dane` weigh 2 in the mail profiles; the rest are 0 in the scan profiles, except `zone_hygiene` (10) and `dnskey_strength` (2) in `authoritative_dns_infra`.
- `lookalikes` and `shadow_domains` are importance 0 in every profile.
- `criticalOverallPenalty` defaults to `0` (was 15), and `emailBonusFull`/`emailBonusMid`/`emailBonusPartial` default to `0` (were 5/3/2). The config keys and code paths remain; an explicit `SCORING_CONFIG` override still applies.
- Unchanged: the critical-gap ceiling (64), the partial-enforcement ceiling (94), the evidence gate, null/UNGRADED abstention and profile detection.
- The `hardening` value remains in the published `CategoryTier` type and `tierSplit` key for compatibility, but no category uses it.

Scores produced under 2.0.0 are not comparable with earlier versions. See `docs/scoring.md` in the repository for the full methodology.
