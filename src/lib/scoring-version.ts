// SPDX-License-Identifier: BUSL-1.1
// bv-oversize-ok: ~808 lines are the scoring-model version history; code is ~50 lines

/**
 * Scoring-model version + config fingerprint, stamped into scan output for
 * reproducibility. A dated client report once became unreproducible in two days
 * because nothing in the output recorded which scoring policy produced it. These
 * two stamps fix that: `SCORING_MODEL_VERSION` pins the policy, and
 * `computeScoringConfigHash()` fingerprints any active `SCORING_CONFIG` override.
 *
 * Runtime-agnostic, Workers-safe (no Node APIs, no `@blackveil/dns-checks` import).
 */

/**
 * Semver for the **scoring policy** — deliberately distinct from the package /
 * server version (`SERVER_VERSION`), which tracks the deployed code, not the
 * scoring model.
 *
 * BUMP THIS whenever scoring policy changes in a way that alters scores or grades:
 * category weights, profile weights, grade thresholds, severity penalties, the
 * `passed`/missing-control rule, a severity reclassification (e.g. the DNSSEC
 * severity decouple — `critical`→`high` with the penalty preserved via
 * `penaltyOverride`), or a change to how the scoring **profile** is detected (the
 * detected profile selects the per-profile weight table via `getProfileWeights`).
 * Bumping it lets a report consumer detect that two scans of the same domain ran
 * under different scoring policies.
 *
 * History:
 * - 1.0.0 — baseline policy as of v3.7.0 (DNSSEC decouple, profile-aware auto scoring).
 * - 1.1.0 — profile detection now requires an active observed control (`controlPresent`)
 *   instead of bare `passed`/finding prose. Corrects `enterprise_mail` over-fire and
 *   sparse-domain misdetection; per-domain score impact is bounded (~±2 pts).
 * - 1.2.0 — `enterprise_mail` now requires enforcing DMARC (p=quarantine|reject) behind a
 *   managed provider, not provider + any one auto-provisioned control (DKIM). Tightens the
 *   stricter-lens membership; reclassified domains move to `mail_enabled` (slightly more lenient).
 * - 1.3.0 — non-apex scan targets no longer fire a false NS/CAA/DNSSEC "missing record"
 *   finding: a subdomain that owns no NS RRset inherits its zone apex's posture
 *   (resolveZoneApex). Removes the CRITICAL missingControl-zero on delegated-parent
 *   subdomains (e.g. mail-sending hosts). Apex-domain scores are unchanged.
 * - 1.4.0 — three measurement-vs-measurement-failure corrections. (a) `detectDomainContext`'s
 *   `failureRatio` now counts only MEASURED checks, so a timed-out/errored check can no
 *   longer push a domain into the lenient `minimal` weight table — i.e. the measurement
 *   failure no longer selects the lens that grades the domain. Scans in which every check
 *   completed are unaffected. (b) A scan completing under `thresholds.evidenceSufficiency`
 *   (default 60%) of its attempted checks is now UNGRADED (`overall`/`grade` null,
 *   `evidenceInsufficient: true`) rather than receiving a confident letter. Grade bands,
 *   category weights and the check matrix are unchanged. (c) Compliance/reporting surfaces
 *   (`map_compliance`, `generate_fix_plan`, `map_registrar_products`, `compare_baseline`,
 *   `prioritize_portfolio_leads`) now ABSTAIN on a check that never completed — `not_assessed` /
 *   `assessed: false` — rather than grading it as a pass or fail; see the `[3.37.0]`
 *   CHANGELOG.md entry for the full per-tool breakdown.
 * - 1.5.0 — three new detection families that penalise previously-unmeasured defects. No
 *   weight, tier, grade band, severity penalty or profile-detection rule changed; scores move
 *   only because real defects are now seen. (a) NS: lame delegation — a delegated nameserver
 *   whose hostname resolves to no address cannot answer for the zone, the "Sitting Ducks"
 *   hijack precondition. Partial (some NS resolving) is a scored `high`; total is routed to
 *   the inconclusive path, NOT scored 0. (b) CAA: a long RRset TTL widens the CA reuse window
 *   (the CA/Browser Forum BRs permit issuing within the TTL **or** 8 hours, whichever is
 *   GREATER), and a CAA policy on an unsigned zone is strippable in transit — read from the
 *   lookup's own AD flag. Both `low`/`info`. (c) DKIM: `s=` admitting neither `email` nor `*`,
 *   `h=` omitting sha256, sha1 alongside sha256, and multiple RRs at one selector. Also two
 *   parser fixes that REMOVE false positives — folding whitespace around `=` is RFC-legal and
 *   previously made every tag on such a record read as absent (for `p=` that surfaced as a
 *   spurious revoked-key finding), and `t=` is an unordered colon list so `t=s:y` missed test
 *   mode. A domain may therefore move in EITHER direction under 1.5.0.
 * - 1.6.0 — MTA-STS absence no longer zeroes its category. The `mta_sts` absence findings
 *   ("No MTA-STS record found", "No MTA-STS or TLS-RPT records found") dropped their
 *   `missingControl: true` metadata, so absence is now a GRADED `medium` (ordinary −15
 *   severity penalty, category ~85) instead of a category-zeroing missing control. This
 *   matches CAA, SVCB-HTTPS and TLS-RPT, which already decline to zero on absence. Evidence:
 *   a 1,000-domain corpus scan (2026-08-03) measured `mta_sts` at a mean 3.3 with 96.5% of
 *   687 measured domains at exactly 0 — a control almost nobody deploys is a flat constant
 *   penalty, not a discriminator. This is an UPWARD re-grade for the large majority of
 *   domains; a domain that already published MTA-STS is unaffected. A deployed-but-BROKEN
 *   policy still keeps its confident `high`/`medium` findings — only ABSENCE changed. No
 *   weight (MTA-STS stays 3, protective), tier, grade band, severity penalty or
 *   profile-detection rule changed. Also recalibrated in this version: the CAA long-TTL
 *   staleness threshold moved from an arbitrary 24h to the CA/Browser Forum 8-hour reuse-window
 *   floor (the only non-arbitrary crossover — below it the floor dominates); the same corpus
 *   observed a maximum CAA TTL of 6h across 135 RRsets, so this finding fires ~never either
 *   way and no score moves because of it.
 * - 1.7.0 — Mailjet joins the core SPF trust-surface catalog, so its trust-surface finding
 *   now participates in the existing weak-DMARC corroboration rule instead of always reading
 *   `info`. The worker post-processor reconstructs its DMARC context from the CORE's trust-surface
 *   finding metadata and falls back to no-corroboration when the core recognised nothing; a
 *   Mailjet-only SPF record previously produced no core finding, so it always took that fallback.
 *   With Mailjet cataloged, a Mailjet include on a domain with `p=none` and relaxed alignment now
 *   surfaces as `medium` (ordinary −15 severity penalty on `spf`) rather than `info` — the same
 *   treatment the other 18 cataloged platforms already received. Domains with enforcing DMARC are
 *   unaffected. No weight, tier, grade band, severity penalty, missing-control rule or
 *   profile-detection rule changed. The affected population is unmeasured against the corpus.
 * - 1.8.0 — the SPF trust surface is scored ONCE instead of twice (#637). `analyzeTrustSurface`
 *   emitted an AGGREGATE "SPF trust surface: N shared platforms" finding (`high`, −25 under
 *   corroboration) AND ALSO charged `medium` (−15) per platform for the SAME condition. The
 *   per-platform findings are now always `info` (penalty 0); the aggregate is unchanged and
 *   remains the single scored signal. This is a DOUBLE-COUNT removal, not a recalibration: no
 *   weight, tier, grade band, severity penalty (`SEVERITY_PENALTIES` untouched),
 *   missing-control rule, corroboration/elevation rule or profile-detection rule changed. The
 *   per-platform findings remain present and fully detailed (same prose, same
 *   `dmarcCorroborated`/`dmarcPolicy`/`dmarcAlignmentMode` metadata) — only the repeated
 *   penalty is gone. Measured: the `spf` category moves UPWARD ONLY, by 0 / +15 / +30 / +60 /
 *   +75 points at 0 / 1 / 2 / 4 / 6 corroborated shared platforms; every multi-platform domain
 *   converges on 75 for the trust surface alone. github.com went `spf` 0 → 35 and overall
 *   67 → 70 (NIST display grade D → C) on its real 19-category `enterprise_mail` roster. A
 *   domain publishing NO SPF record still scores 0 — restoring the discrimination the stacked
 *   penalty had erased, since a valid working record and no record at all both read 0 before.
 *   No domain can move down: the change only lowers severities, and the two `spf` category
 *   interactions (`no_spf_no_dmarc`, `no_spf_no_dkim`) are gated on `maxScore: 0`, so a higher
 *   `spf` can only stop them firing. Applied identically to BOTH copies of the analyzer (core
 *   `packages/dns-checks/src/checks/spf-trust-surface.ts` + worker
 *   `src/tools/spf-trust-surface.ts`); the worker post-processor never recomputes the score, so
 *   the score change originates entirely in the core package — direct package consumers
 *   (bv-web-prod) re-grade identically.
 * - 1.8.0 — `txt_hygiene` stops charging per-record for one condition (#642). The jurisdiction
 *   and stale-integration loops emitted one finding PER RECORD, so a domain with six records
 *   from the same service paid six penalties for a single problem. Both now group by service
 *   and emit one finding carrying `recordCount` + `records` metadata. UPWARD ONLY, and capped
 *   at +1 point overall: `txt_hygiene` is a hardening category, and the hardening tier is
 *   binary (1.0 pt iff `score >= 50 && passed`), so the category can gain at most its single
 *   point. Anti-flattening confirmed: four DISTINCT problems still produce four penalties —
 *   only repeats of the SAME problem consolidate.
 * - 1.8.0 — the non-mail email-auth downgrade is now GATED ON INHERITED ENFORCEMENT and runs
 *   for the first time (#643). Two defects compounded here. (1) The predicate `hasNoMx` tested
 *   for a finding title no production path emits, so `adjustForNonMailDomain` had never once
 *   run against real DNS. (2) Underneath it, the downgrade was UNGATED: `severity: 'info'` was
 *   assigned outside the `apexDmarcCovers` conditional, so that boolean only selected a prose
 *   string while EVERY no-MX domain would have been downgraded. Repairing (1) alone would have
 *   shipped (2): measured at +7 to +23 points across ~28.6% of domains, crossing two to three
 *   NIST display bands, and handing a clean pass to domains `check_mx` concurrently reports as
 *   spoofable. That is unsound — absent MX means the domain cannot RECEIVE mail and says
 *   nothing about whether it can be SPOOFED AS A SENDER, which is what SPF/DKIM/DMARC defend.
 *   So the downgrade now fires ONLY where the parent's DMARC `sp=`/`p=` is `quarantine` or
 *   `reject` — real inherited enforcement, and what CLAUDE.md had documented all along. Apex
 *   domains have no parent to inherit from and therefore never qualify. Net effect vs the
 *   PRODUCTION baseline (where the downgrade never ran): unchanged for every apex domain, and
 *   for subdomains changed only where enforcing parent coverage demonstrably exists.
 * - 1.9.0 — omitted hardening categories are no longer scored as failed controls. A consumer
 *   submitting a PARTIAL roster now has every absent hardening category excluded uniformly,
 *   matching the core/protective absent-result semantics; submitted-and-measured hardening
 *   failures stay in the denominator as failures, and timeout/error results stay inconclusive.
 *   UPWARD for partial-roster consumers, no change for a full 19-category `scan_domain` roster.
 *   (Entry backfilled — the constant was bumped in the 3.47.0 cut without a history line.)
 * - 1.10.0 — the CORE SPF trust surface now COUNTS unrecognized shared senders (#572 part 2).
 *   `analyzeTrustSurface` in `packages/dns-checks` recognised only CATALOGED multi-tenant
 *   platforms and emitted its aggregate at `matchedPlatforms.length > 1`, while the worker copy
 *   (`src/tools/spf-trust-surface.ts`) had ALSO counted hosts matched by a generic heuristic —
 *   any include/redirect target carrying an `spf` / `_spf` / `spfNN` label — since #566. The two
 *   copies therefore disagreed on the ONE number that is scored: `platformCount`, and whether the
 *   aggregate fires at all. The core adopts the worker's heuristic verbatim, closing the last
 *   behavioural gap between them (the catalog gap closed in 3.42.0, #572 part 1).
 *
 *   DOWNWARD ONLY, and by exactly one severity step. The per-member findings are `info` (0
 *   penalty) as of 1.8.0, so an unrecognized sender can only ever change the score by pushing
 *   `delegated.length` across the aggregate's `> 1` threshold. Affected shape: a domain with
 *   exactly ONE cataloged platform plus at least one uncataloged `spf`-labelled include (or zero
 *   cataloged plus two or more uncataloged) — it previously produced NO aggregate and now
 *   produces one. Magnitude when weak DMARC corroborates: the aggregate is `high`, so the `spf`
 *   category moves 100 → 75, ≈3 points of overall score on a representative healthy 19-category
 *   `mail_enabled` roster (measured: 97 → 94). Uncorroborated, the aggregate is `info` and the
 *   score does not move at all — only the finding list grows. Domains already at 2+ cataloged
 *   platforms see only a larger `platformCount` and longer prose, never a new penalty; domains
 *   with no shared senders are untouched. First-party hosts (`mail.mycompany.com`) do NOT match
 *   the heuristic and are never counted. Corroboration is broad — anything short of
 *   `p=reject; pct=100` with strict alignment on both `aspf`/`adkim` — so the affected population
 *   is essentially "the qualifying include shape", not "the qualifying DMARC posture"; it is
 *   UNMEASURED against the 1,000-domain corpus. No weight, tier, grade band, severity penalty
 *   (`SEVERITY_PENALTIES` untouched), missing-control rule, corroboration/elevation rule or
 *   profile-detection rule changed. The change lands in the CORE package, so direct package
 *   consumers (bv-web-prod calls `checkSPF`, never the worker wrapper) re-grade identically and
 *   stop under-counting; the worker's OUTPUT is unchanged, because its post-processor already
 *   replaced the core's trust-surface findings with exactly these.
 * - 1.11.0 — a CLAIMABLE lame delegation is now `critical` with a DECLARED `verified`
 *   confidence, and `ns` importance moves 2 → 3 in `mail_enabled` and `enterprise_mail` only
 *   (`non_mail`/`web_only` were already 3; `minimal` 1 and `authoritative_dns_infra` 15 are
 *   untouched — a flat "2→3" would have double-bumped two profiles). Severity ALONE would have
 *   moved nothing: `verifiedCriticalCount` counts findings that are both `critical` AND
 *   `verified`, and confidence is only `verified` when explicitly declared, so the stamp is
 *   what makes the escalation register. DOWNWARD, and only for domains where claimability was
 *   MEASURED — the dead nameserver's registrable base domain must answer NXDOMAIN, so an
 *   attacker can register it and become authoritative; SERVFAIL/REFUSED/NODATA never qualify.
 *   Measured on a `mail_enabled` roster with dmarc degraded to 75: **97 (A+) → 82 (B+)**,
 *   exactly the −15 `criticalOverallPenalty`, with the `ns` category at 60 in BOTH arms. No
 *   grade ceiling is involved: the finding sets no missing control and
 *   `PROFILE_CRITICAL_CATEGORIES` is untouched. Prevalence 130 of 94,826 domains scanned on
 *   the dns-recon lane (0.137%) — a LANE figure, not corpus-wide. Total-lame is unchanged and
 *   still routes to the inconclusive path: a zone whose nameservers all failed to resolve is a
 *   measurement failure, not a hijackable domain. No weight outside `ns`, no tier, grade band,
 *   `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
 * - 1.12.0 — a domain's own NAME can no longer zero a category. `scoreIndicatesMissingControl`
 *   matched `MISSING_CONTROL_REGEX` against a finding's title AND detail, and many findings
 *   interpolate the scanned domain, a nameserver host, an MX host or a policy URL into that
 *   detail — so any subject whose NAME contained `missing`/`required`/`not found` zeroed the
 *   category, and (dnssec being critical in every profile) also tripped the 64-point
 *   critical-gap ceiling. Measured LIVE in production: `missingkids.org` scored `dnssec` 0 and
 *   overall 64/D where `github.com` scored 60 and 88/A on BYTE-IDENTICAL findings. The gate now
 *   tests a subject-data-free projection (`redactSubjectData`) — URLs, emails and DNS-name-shaped
 *   tokens redacted, plus an opt-in `metadata.subjectTerms` for values that are not structurally
 *   recognisable. The regex and every emitted string are UNCHANGED; only the gate's input moves,
 *   so authored prose still zeroes exactly as before (all four intended zeroers re-verified).
 *   UPWARD only, and only for subjects whose own identifiers contained a trigger word.
 *   Second change, same class: a deployed-but-broken MTA-STS policy no longer scores worse than
 *   no policy at all — the `max_age`-omitted case measured 0/FAILED and is now 88/pass, giving
 *   the ladder enforce 100 > testing 95 > MX-gap 90 > RFC-invalid 88 > unretrievable 85 =
 *   mode:none 85 = absent 85. An UNRETRIEVABLE policy (404/5xx, redirect, oversized body) ties
 *   absence rather than beating it: publishing a TXT record plus a CNAME to any 404 host needs
 *   no HTTPS service, certificate or policy file, so an earlier cut of this ladder handed it +3
 *   over deploying nothing. 88 is reserved for a policy that is genuinely served and merely
 *   RFC-invalid — the line is retrievability, not validity.
 *   No parity fixture expectation moved. `SEVERITY_PENALTIES`, weights, tiers, grade bands,
 *   profile detection and the missing-control RULE are all untouched.
 * - 1.13.0 — DMARC `pct=`/`ri=` tokens are now parsed STRICTLY per RFC 7489 §6.3 ABNF
 *   (`pct` is 1*3DIGIT, `ri` is 1*DIGIT), plus two measurement-integrity guards that move no
 *   score any production scan produces. (a) The strict parse is a NEW DETECTION on
 *   trailing-garbage tokens: `parseInt`'s prefix-parsing accepted `pct=100%` / `pct=100abc`
 *   as a valid 100 (no finding) and `ri=86400x` as a valid 86400 (no finding); both now draw
 *   the EXISTING `medium` invalid-value finding at its existing −15 penalty — RFC 7489
 *   §6.6.3 has receivers discard syntactically invalid records, so a malformed tag can mean
 *   no DMARC at all at strict receivers, and scoring the token as valid asserted something
 *   the RFC contradicts. Tokens like `pct=50abc` merely swap which medium finding fires
 *   (partial-coverage → invalid; same penalty); `pct=050` stays ABNF-valid. DOWNWARD only,
 *   by one medium (−15) per malformed tag, and ONLY for records carrying a malformed
 *   `pct=`/`ri=` token; the affected population is UNMEASURED against the corpus — plausibly
 *   small but not written up as zero. No parity fixture carries such a token. (b) The
 *   critical-gap ceiling can no longer be armed by an UNMEASURED check: `buildGenericContext`
 *   now gates its `missingControls` population on `isCheckMeasured` like every sibling map,
 *   and `computeGenericScore` ignores a gap key that is simultaneously transient. Latent —
 *   no current transient finding text matches `MISSING_CONTROL_REGEX` — but the latency was
 *   an accident of today's error strings (`buildDnsErrorResult` passes upstream DNS error
 *   text through verbatim), guaranteed by nothing. (c) `scoreIndicatesMissingControl` now
 *   takes its confidence through `inferFindingConfidence`'s validated declared-then-infer
 *   read: an out-of-union declared `confidence` (unvalidated cache re-read) previously
 *   disarmed zeroing silently; it now falls through to inference like an undeclared finding.
 *   Also declared (`missingControl: true`) on the DMARC no-record finding — behaviour-neutral,
 *   the prose already zeroed; the flag makes the intent survive a reword. `SEVERITY_PENALTIES`,
 *   weights, tiers, grade bands and profile detection are all untouched.
 * - 1.14.0 — two previously-unmeasured email/DNS defects now affect category scores using
 *   existing penalties. (a) DNSSEC can no longer treat a resolver's AD flag as proof that an
 *   unsigned zone is protected: a validated pass now requires both a child DNSKEY and a parent
 *   DS. The affected shape (AD=true with neither record) moves DOWN from 100 to the canonical
 *   unsigned-zone score of 60 and no longer emits an affirmative cryptographic-verification
 *   claim. (b) The measured `resend` DKIM selector joins the bounded default probe list, so a
 *   weak key that was previously hidden behind another sender's healthy key now receives the
 *   existing legacy-RSA finding and penalty. Affected domains can move DOWN from a clean pass;
 *   no severity, weight, tier, grade band, missing-control rule or profile-detection rule
 *   changed. The DMARC `p=none; sp=none` correction shipped in the same package is explicitly
 *   score-neutral (its new finding is `info`) but restores the evidence consumed by attack-path
 *   analysis. Affected population for all three shapes is unmeasured against the corpus.
 * - 1.15.0 — relaxed SPF alignment (`aspf=r`/unset) is a severity reclassification `low` →
 *   `info` (#842): the "Relaxed SPF alignment" DMARC finding no longer carries the −5 low
 *   penalty, and its detail now states the precondition for strict alignment instead of a
 *   bare "consider aspf=s". Rationale, measured not theoretical: the classifier receives
 *   only record-derived facts, so whether strict alignment is ACHIEVABLE cannot be
 *   determined — and for any ESP-relayed domain (Resend, SendGrid, Mailchimp, Postmark,
 *   SES with a custom MAIL FROM) the return-path sits on a subdomain, so `aspf=s`
 *   guarantees SPF-alignment failure on 100% of that traffic and converts a two-legged
 *   DMARC posture into a one-legged one. Following the old advice on our own production
 *   domain rejected 21 legitimate messages outright (1,045 aggregate-report records,
 *   2026-08-30) whenever DKIM also failed. UPWARD only, +5 on the `dmarc` category for
 *   every domain with `aspf=r`/unset (the common case); `aspf=s` domains and the strict
 *   fixture are unchanged, and `adkim` (whose strict mode does not depend on the
 *   return-path) keeps its existing low. Five DMARC parity fixtures moved up by exactly 5.
 *   The finding title is unchanged (assess_spoofability matches it by prefix). No weight,
 *   tier, grade band, `SEVERITY_PENALTIES` entry, missing-control rule or
 *   profile-detection rule changed.
 * - 1.16.0 — a missing-control rule correction on `dnssec` (#850). A DS or DNSKEY lookup
 *   that THREW, next to published DNSSEC material on the other leg, was recorded as a
 *   MEASURED broken chain: `missingControl: true` zeroed the category, and because `dnssec`
 *   is critical in all six profiles the `criticalGapCeiling` then capped the WHOLE domain at
 *   64 — grade D for a genuinely signed zone, caused by a transient resolver failure. The
 *   unmeasured shape now returns the repo's standard non-answer contract instead
 *   (`checkStatus: 'error'` + `score: 0` + `partial`), so the category is EXCLUDED from the
 *   scan score and renormalized rather than scored 0, and the transient-zero retry can fire.
 *   `controlPresent` moves from `false` to `undefined` on that path — "could not be
 *   determined", not a definitive "not working" — which also removes it as a
 *   profile-detection input for those runs. Scores move UPWARD and only for scans that hit
 *   the failed-probe path; a scan in which both legs answered is bit-for-bit unchanged. No
 *   weight, tier, grade band, `SEVERITY_PENALTIES` entry or severity label changed.
 *   (`check_dnssec_chain`'s parallel ordering fix in #852 is NOT reflected here: it is a
 *   standalone tool whose category is outside the `CheckCategory` union, so it contributes
 *   nothing to a scan score.)
 * - 1.17.0 — structured `metadata.missingControl: true` and legacy deterministic prose now
 *   feed one canonical missing-control predicate at every scoring layer. Before this change,
 *   both paths zeroed the category in `buildCheckResult`, but `buildGenericContext` populated
 *   the whole-scan `missingControls` map from prose inference alone. On an otherwise identical
 *   measured DMARC roster, structured intent therefore produced 71/C+ while equivalent prose
 *   armed the critical-gap ceiling and produced 64/C. The structured declaration now also
 *   drives the critical-gap ceiling and email-bonus guards; timeout/error checks remain gated
 *   by `isCheckMeasured` and cannot assert absence. DOWNWARD only for measured critical
 *   categories whose finding declares `missingControl: true` without also matching the legacy
 *   prose regex; findings that already matched prose and all inconclusive results are unchanged.
 *   Affected population is UNMEASURED. No weight, tier, grade band, severity penalty,
 *   profile-detection rule or check roster changed.
 * - 1.18.0 — corrected two affirmative-safety inversions. A DNSKEY without a parent DS
 *   is an RFC 4033 insecure delegation, not a bogus chain: it now scores 60 like an
 *   unsigned zone and no longer arms the critical-gap grade-D ceiling. Well-formed TLSA
 *   records whose certificate association has not been compared against the served
 *   certificate now receive a low deduction instead of an unsupported perfect score.
 *   UPWARD for DNSSEC islands; DOWNWARD for domains publishing unverified TLSA records.
 * - 1.19.0 — DMARC `p=none` is a missing ENFORCEMENT control. The `DMARC policy set to
 *   none` finding moves `medium` → `high` and declares `missingControl: true`, zeroing
 *   the dmarc category (was ~75–85) and arming the critical-gap ceiling (64, NIST
 *   display D) in the profiles where dmarc is critical — `mail_enabled` /
 *   `enterprise_mail` only; non-mail profiles gain no ceiling. Rationale: a receiver
 *   applying p=none takes no action on failing mail (RFC 9989 §5.1.4 "Monitoring
 *   Mode"), so for enforcement it is equivalent to publishing nothing — BitSight
 *   grades the two identically, and no surveyed grader treats p=none as protective.
 *   NZ SGE mandates p=reject on all email-enabled domains by October 2026. Operator
 *   ratified 2026-09-01 (bv-web-prod research spec
 *   docs/superpowers/specs/2026-09-01-dmarc-pnone-and-nonmail-grading-research.md).
 *   MEASURED population (2,000-domain random sample of the bv-web GSI corpus,
 *   direct DoH probe, n=1,953 measured): 12.7% of domains publish p=none (vs 75.7%
 *   no record, 11.7% enforcing); of the p=none cohort, 50.0% scored >64 before this
 *   change (mean 65.1) and would now cap, 32.7% drop a NIST display letter
 *   (C/B/A → D). DOWNWARD only, and only for p=none domains; absent/enforcing
 *   postures and every other category are bit-for-bit unchanged. The finding TITLE
 *   is unchanged (impersonation escalation, dmarcIsWeak, spoofability posture and
 *   rollout planning all match on it). No weight, tier, grade band,
 *   `SEVERITY_PENALTIES` entry or profile-detection rule changed.
 * - 1.20.0 — `web_only` weights the NON-SENDER LOCKDOWN (Option B of the 2026-09-01
 *   research spec, operator ratified 2026-09-02). `web_only` identity weights move
 *   from 0 to the values `non_mail` has always carried — spf 0→2, dmarc 0→3,
 *   mx 0→1 (dkim stays 0: a non-sender cannot earn sender DKIM marks; the NZ SGE
 *   blank-key wildcard variant was examined and not adopted). The per-check rubric
 *   already scored the lockdown correctly (check-mx: no-MX+no-SPF → spoofable,
 *   missingControl, 0; no-MX+`v=spf1 -all` → "Correctly-configured non-mail
 *   domain" per NIST SP 800-177r1 §4.4.2; RFC 7505 null MX recognized; dmarc:
 *   reject/quarantine/none graded) — zero weight simply multiplied it away, so a
 *   fully spoofable unconfigured domain and a locked-down one scored identically.
 *   Weights-only, NO ceiling: spf/dmarc stay OUT of
 *   `PROFILE_CRITICAL_CATEGORIES.web_only`. MEASURED population (same 2,000-domain
 *   GSI corpus sample, 3-record DoH probe 2026-09-02, n=1,926 measured): 59.6% of
 *   the corpus has no MX; of that cohort 93.1% publishes NONE of the lockdown
 *   records (0.4% has the full triple), so a p=none-style hard cap would re-grade
 *   ~55% of the index in one release — the weights bound the movement to ≤11.3
 *   points instead (spf+dmarc = 5/33 of the 70-pt core tier + mx = 1/28 of
 *   protective; measured live anchor fundhaus.app 82/B → ≈76/NIST C). DOWNWARD for
 *   un-locked-down no-MX domains, UPWARD-neutral (unchanged 100) for locked-down
 *   ones; `non_mail` and every mail profile are bit-for-bit unchanged.
 * - 1.21.0 — the SCANNER'S OWN I/O failure inside `checkMTASTS` no longer scores the
 *   domain (issue #889, dns-checks 1.33.0). Three catch paths used to convert a thrown
 *   policy fetch (ECONNRESET, TLS/egress failure, the package's own 4s
 *   `AbortSignal.timeout`, a `RobotsDisallowedError` from the gate, a resolver failure
 *   for `mta-sts.<domain>`) or a rejecting `_smtp._tls` / `_mta-sts` TXT lookup into a
 *   SCORED finding with no `checkStatus` — `medium` "policy fetch failed" (category 85)
 *   and `low` "DNS query failed" (category 95) — folded into the profile score as a
 *   measured deficiency, byte-for-byte indistinguishable from a domain that lacks the
 *   control. They now return the not-assessed shape the rest of the model already uses
 *   (`checkMX`, `buildDnsErrorResult`): `checkStatus: 'timeout'` (AbortError /
 *   TimeoutError) or `'error'`, `score: 0`, `passed: false`, `partial: true`, and an
 *   `info` finding carrying `inconclusive: true` + `notAssessedReason`
 *   (`policy_fetch_failed` | `dns_query_failed` | the existing `robots_disallowed`
 *   vocabulary), so the category is EXCLUDED and renormalised (shown n/a) and the
 *   scan-path transient-zero retry can fire. A DEFINITE answer is unchanged: a non-ok
 *   HTTP status on the policy URL keeps its `high`, an empty TXT answer keeps its graded
 *   absence finding, and the MX-coverage sub-check keeps its silent abstention.
 *   A TLS-RPT lookup failure beside a DEFINITE MTA-STS measurement (a policy 404, a
 *   missing record) does NOT abstain the category: the measured findings score as
 *   before and the sub-probe failure rides along as an unscored `info` (was −5).
 *   Direction: NOT one-way. The category is EXCLUDED and the profile weights are
 *   renormalised over the remaining measured categories, so the overall score moves
 *   toward the mean of those categories — UP when that mean exceeds the 85 / 95 the
 *   failed probe used to contribute, DOWN when it is below. Only scans that hit the
 *   failed-probe path are affected; every measured scan is bit-for-bit unchanged. No
 *   weight, tier, grade band, `SEVERITY_PENALTIES` entry or profile-detection rule
 *   changed. Population UNMEASURED against the corpus (a scanner-side transient by
 *   definition has no stable prevalence).
 * - 1.22.0 — `check_dane_https` VERIFIES TLSA pins against the certificate the host
 *   serves (issue #841, dns-checks 1.34.0). The served leaf / SPKI / chain digests are
 *   captured by bv-tls-probe over the operator-only `BV_TLS_PROBE` binding (paid-tier
 *   scans only, launched only when TLSA records exist) and compared per RFC 7671 —
 *   DANE-EE / PKIX-EE against the leaf, DANE-TA / PKIX-TA against any served chain member,
 *   matching types 0/1/2 as full data / SHA-256 / SHA-512. The scoring inversion this
 *   issue measured (a stale pin at 100, its removal at 95) ends: the ladder is now
 *   VERIFIED 100 (`info`, `certificateMatchVerified: true`) > ABSENT 95 (unchanged `low`)
 *   > MISMATCH 75 (`high` "pin does not match the served certificate", −25). A probe that
 *   was attempted but returned no certificate (cold-cache "pending", capture failure,
 *   off-host redirect, host mismatch, unreachable, probe 5xx) leaves the pin UNVERIFIED:
 *   the SAME `low` 95 as the no-probe path (operator-ratified 1.18.0 posture — every
 *   unverified state is 95, so "we tried and learned nothing" never outscores the honest
 *   self-host disclosure), with `certificateProbe` + `notAssessedReason` metadata naming
 *   the sub-state. `partial: true` (not cached, re-tried next scan) only for TRANSIENT
 *   reasons (`certificate_probe_pending`, `capture_failed`, `unreachable`,
 *   `probe_unavailable`); permanent ones (`off_host_redirect`, `host_mismatch`, and
 *   `chain_truncated` — a trust-anchor pin matching no retained entry of a chain the
 *   probe truncated; leaf usages 1 / 3 are unaffected) cache normally. NO `checkStatus`
 *   and no `inconclusive` marker — the TLSA measurement itself is real, so the category
 *   stays completed and scored. Direction: UPWARD 95 → 100 ONLY for pins verified against
 *   the served certificate; DOWNWARD 95 → 75 ONLY for measured mismatches (≈0.09 overall
 *   points either way at protective weight 2). Every unverified state is unchanged at
 *   95, so self-hosts without the binding (and `check_dane`, SMTP/25, which the
 *   HTTPS-only probe cannot serve) are bit-for-bit unchanged and operator deploys move
 *   only on an actual comparison. Absence is unchanged. CEILING SAFETY:
 *   `dane_https` is in `PROFILE_CRITICAL_CATEGORIES` for `non_mail` / `web_only`, so a
 *   `high` that read as a missing control would cap the whole scan at 64; the mismatch
 *   prose is kept clear of the `MISSING_CONTROL_REGEX` triggers, declares no
 *   `missingControl`, and the package test proves both predicates decline and a web_only
 *   scan with a mismatch stays above 64. Also in this version: maturity staging counts a
 *   DANE pin toward Stage 4 only when the finding carries `certificateMatchVerified:
 *   true` (previously a title regex promoted unverified SMTP pins). No weight, tier, grade
 *   band, `SEVERITY_PENALTIES` entry or profile-detection rule changed. Population
 *   UNMEASURED against the corpus: DANE-for-HTTPS adoption is ≈0% and the mismatch rate
 *   within it is unknown; the only measured instance is the issue's own repro domain.
 * - 1.23.0 — DANE pin verification KILL-SWITCHED (dns-checks 1.35.0, server 3.75.1).
 *   The 1.22.0 capture source — bv-tls-probe's headless browser inside Cloudflare
 *   Browser Rendering — does not observe the origin's certificate: Browser Rendering
 *   egresses page traffic through a TLS-terminating proxy that re-signed all three
 *   non-Cloudflare origins measured (Cloudflare-fronted origins were not measured) with
 *   a per-session "Mockttp Cert - DO NOT TRUST" CA. Measured
 *   2026-09-04 (prod + a remote-binding dev run): fedoraproject.org, kernel.org and
 *   www.debian.org all captured a Mockttp RSA leaf present in no CT log, while openssl
 *   saw their real keys — fedoraproject.org's real SPKI matched its `3 1 1` TLSA record
 *   exactly, yet 3.75.0 scored it `high` "pin does not match" (75). Every comparison from
 *   that vantage is a guaranteed mismatch, so the wrapper now hands the analyzer NO
 *   certificate when the binding is present: the pin takes the unverified `low` 95 with
 *   `certificateProbe: 'failed'` + `notAssessedReason: 'probe_vantage_intercepted'`
 *   (PERMANENT — not `partial`, cached normally, and no probe call is spent). The 1.22.0
 *   ladder (verified 100 / mismatch 75) is retained in the package for a future capture
 *   that genuinely observes the origin (`DANE_PIN_VERIFICATION_ENABLED` in
 *   src/lib/tls-probe-binding.ts) but is unreachable in production. Maturity staging is
 *   unchanged (Stage-4 DANE credit still requires `certificateMatchVerified: true`, which
 *   no production scan can now carry — DANE contributes nothing to Stage 4 until a real
 *   capture exists; it is one of six hardening signals, never a sole gate). Direction:
 *   UPWARD 75 → 95 for every operator-tier scan that hit the false mismatch (≈0.09
 *   overall points at protective weight 2); no legitimate 100 was ever produced, so
 *   nothing moves down. Self-hosts and free-tier scans are bit-for-bit unchanged. No
 *   weight, tier, grade band, `SEVERITY_PENALTIES` entry or profile-detection rule
 *   changed. Population: every domain with a `_443._tcp` TLSA RRset scanned at operator
 *   tier since 3.75.0 (≈0% adoption; fedoraproject.org is the measured instance).
 * - 1.24.0 — issue review calibration: 1024-bit RSA DKIM is medium (RFC 8301
 *   permits 1024, recommends 2048); revoked-only/truncated keys are high, and multiple
 *   revoked selectors no longer imply a non-sending domain. Synthetic single-key
 *   scores are 100 (2048), 85 (1024), 75 (revoked/truncated), 60 (512).
 *   SPF soft fail is info during explicit DMARC monitoring and low at enforcement;
 *   unknown/missing DMARC stays low. RUA authorization compares DNS-tree-walk org
 *   domains and uses the policy owner for inherited records, removing false penalties.
 *   Intercepted TLS-version enrichment is disabled. No weights or grade bands change.
 *   The `ns`/`mx`/`caa` transient-failure paths now share `buildNotAssessedResult`, which
 *   adds `partial: true` alongside the existing `checkStatus: 'error'`. Scores are
 *   unaffected — those categories were already EXCLUDED by `checkStatus` — but the
 *   abstention is no longer written to the 5-minute cache, so a transient resolver
 *   failure is retried on the next scan instead of being pinned for five minutes.
 * - 1.25.0 — `zone_hygiene` no longer scores wildcard-synthetic sensitive-subdomain hits
 *   (#930). The check probes ten internal-looking names (vpn, admin, staging, …) and
 *   scored every answer as a `medium` "Internal subdomain resolves publicly"; on a zone
 *   with a wildcard record EVERY name answers, so a domain with none of those hosts took
 *   ten mediums plus "Excessive internal subdomain exposure" (−165, category floored to
 *   0 — measured on futuresoft.dk, `*.futuresoft.dk A`). One random-label canary now
 *   precedes the sweep (at most one more to confirm a round-robin wildcard answer), read
 *   raw so it carries both the addresses and the CNAME target the resolver followed. A
 *   hit is wildcard-synthetic when its CNAME target is the wildcard's (a `*.zone CNAME
 *   cdn` pool hands each label its own address subset) or when EVERY one of its addresses
 *   is a wildcard answer; synthetic hits fold into ONE `info` observation, any other hit
 *   keeps its scored `medium`, and only those count toward "Excessive". A CNAME-only
 *   canary answer (dangling wildcard alias) still counts as a wildcard. The clean "No
 *   sensitive subdomains resolve publicly" verdict is withheld on a wildcard zone. A canary
 *   that itself FAILS abstains: sweep skipped, `inconclusive` + `errorKind` (never
 *   `missingControl`), `partial`; if the SOA half produced no scored evidence the result
 *   is `checkStatus: 'error'` so the engine EXCLUDES the category (an unflagged all-info
 *   result would enter the weighted score as a clean 100 — `isCheckMeasured` treats an
 *   absent status as measured), otherwise the SOA evidence stands. UPWARD only for
 *   wildcard zones — non-wildcard zones produce byte-identical findings. The wildcard
 *   itself stays scored once, by `ns` ("Wildcard DNS detected", medium). `zone_hygiene`
 *   is Hardening (bonus-only, ~1.4 pts), so the overall-score movement is bounded by that.
 *   No weight, tier, grade band, severity penalty or profile-detection rule changed;
 *   `@blackveil/dns-checks` is untouched (the check is worker-side), so the package /
 *   parity-corpus version stays at 1.36.0.
 * - 1.26.0 — DMARC partial enforcement is a real gradient and gates the top letter
 *   (`@blackveil/dns-checks` 1.37.0 → 1.38.0, parity corpus 1.38.0). Measured 2026-09-10
 *   on the 1.25.0 package (mail_enabled, every other check perfect): absent 64 · p=none
 *   64 · p=quarantine 100 · p=reject 100 · reject+strict 100 — quarantine and reject were
 *   score-IDENTICAL, so the model offered no gradient toward the end state that NZ SGE
 *   (Oct 2026), US BOD 18-01 and BSI TR-03182 all name: p=reject. Two coupled changes,
 *   both declared STRUCTURALLY (`metadata.partialEnforcement: true`, consumed by the new
 *   `findingsIndicatePartialEnforcement`; no prose regex — the 2026-08-20 subject-data
 *   incident is why a second prose gate was not added): (1) `DMARC policy set to
 *   quarantine` moves `low` → `medium` and declares partial enforcement, and `DMARC not
 *   applied to all emails` (pct<100) keeps `medium` and gains the declaration; (2) the
 *   generic engine caps the overall at a new `thresholds.partialEnforcementCeiling` (94,
 *   the top of NIST display A) when a CRITICAL category is partially enforced and not
 *   already a critical gap. The ceiling is critical-category-keyed, so dmarc arms it in
 *   `mail_enabled` / `enterprise_mail` ONLY — the CEILING cannot arm in web_only /
 *   non_mail / minimal / authoritative_dns_infra by construction. The SEVERITY step is
 *   profile-independent: a p=quarantine domain in web_only / non_mail moves 99 → 98 on an
 *   otherwise-perfect roster (dmarc weight 3 there), minimal 99 → 99 — so a non-mail
 *   quarantine domain sitting exactly on a NIST boundary can drop a letter. Ordering
 *   preserved: absent/none (64, D) < partial enforcement (≤94, A) < full reject (100, A+).
 *   The operator's original "cannot pass D without p=reject" cap was adjudicated AGAINST
 *   (none of the 12 peer graders surveyed in bv-web-prod's 2026-09-01 spec §3 caps a
 *   composite grade even on p=none — two of the 12 were unverified displays — so a
 *   fortiori none does on quarantine; it would also flatten quarantine into the
 *   no-record bucket), and quarantine is deliberately NOT a missing control. DIRECTION:
 *   DOWNWARD ONLY. Mail-profile domains at p=quarantine or pct<100 take the 94 ceiling
 *   (including a subdomain inheriting sp=quarantine — the effective policy is what
 *   scores); every quarantine domain in any profile takes the −10 category step (≈−1
 *   overall in non-mail profiles). MAGNITUDE: dmarc category on the `p=quarantine + rua` parity fixture
 *   85 → 75 (−5 → −15 on the one finding; the task brief's 85 → 70 assumed a −20 step
 *   that `SEVERITY_PENALTIES` does not have), the inherited-sp=quarantine fixture 75 → 65,
 *   `p=quarantine; pct=50` 70 → 60; a perfect quarantine mail domain 100 → 94 overall,
 *   i.e. NIST display A+ → A. The engine's INTERNAL 9-band `grade` still reads A+ at 94
 *   (`grades.aPlus` = 92) — it is the customer-visible NIST letter that moves; the
 *   9-band is unchanged and non-display. POPULATION: 5.5% of a 1,953-domain GSI sample
 *   (107 domains) sit at p=quarantine vs 120 at p=reject; the reject-with-pct<100 share is
 *   UNMEASURED on our corpus (DMARCeye Q1 2026 reports ~6% of enforcing domains use a
 *   staged pct). Absent / p=none / reject-at-pct=100 postures and every other category
 *   are bit-for-bit unchanged. `ScanScore` gains optional `criticalGaps` /
 *   `partialEnforcementGaps` (additive) so a consumer can read WHICH ceiling capped a
 *   score. Finding TITLES are unchanged (assess_spoofability, generate_rollout_plan and
 *   maturity staging match on them); `explain_finding` gains a `DMARC_POLICY_QUARANTINE`
 *   detail signature so the reworded finding resolves to its own narrative rather than
 *   the generic medium bucket. `sp=` and `t=y` classifier semantics are untouched. The
 *   2026-08-26 twin DEFERs (`sp=none`, and `pct<100` read as enforcing) concern
 *   bv-web-prod's consumer-side `dmarcEnforcing` boolean, not this engine's scoring; this
 *   entry DOES change `pct<100` SCORING (flag + ceiling) and leaves `dmarcEnforcing`
 *   alone. No weight, tier, grade band, `SEVERITY_PENALTIES` entry or profile-detection
 *   rule changed.
 * - 1.27.0 — `subdomain_takeover` and `dkim` abstain when every probe fails (#948,
 *   dns-checks 1.39.0). This REVERSES DIRECTION relative to 1.24.0/#900: those entries
 *   moved already-excluded categories onto a shared helper without changing a score. This
 *   one newly EXCLUDES categories that were previously SCORED, because both checks were
 *   swallowing a thrown DNS query and returning a COMPLETED result (no `checkStatus`)
 *   carrying a confident verdict for a measurement that never happened. `subdomain_takeover`
 *   moves from a false 100 ("No dangling CNAME records found", passed, cached) to n/a; `dkim`
 *   moves from a false 50 (a `high` "No DKIM records found among tested selectors" derived
 *   from 41 selectors that all threw) to n/a. Both now return
 *   `buildNotAssessedResult(..., 'error')` — score 0, `passed: false`, `partial: true`,
 *   `checkStatus: 'error'` — so the engine renormalises them out of the weighted score
 *   (`isCheckMeasured`), `scan_domain`'s transient-zero retry can fire (`shouldRetry`
 *   requires `'error'`, never `'timeout'`), and the non-answer is not written to the 5-minute
 *   per-check cache. The abstention findings are `info` and carry `inconclusive` +
 *   `errorKind: 'dns_error'`, never `missingControl` (#638 law).
 *   The rule is ZERO-answered, not a ratio: a PARTIAL failure still emits the existing
 *   verdict at its existing severity and score, but narrows its metadata to what answered —
 *   DKIM's `selectorsChecked` is now the answered selectors plus a new `selectorsUnmeasured`
 *   list, and the clean takeover verdict carries `subdomainsUnmeasured`. A found DKIM
 *   selector still returns a completed result no matter how many siblings failed (positive
 *   evidence is monotone). Direction: DOWNWARD in the sense that two false passes/floors
 *   become n/a, but no domain whose probes answer changes by a single point — a domain with
 *   a working resolver produces byte-identical findings. Population: only scans where every
 *   probe for a category threw (a resolver outage or a fully blocked path), which the corpus
 *   cannot size because the defect made those scans indistinguishable from clean ones. No
 *   weight, tier, grade band, `SEVERITY_PENALTIES` entry or profile-detection rule changed.
 * - 1.28.0 — the wildcard canary sees every record family (#942, dns-checks 1.40.0). Both
 *   wildcard canaries queried A ONLY, and the DoH record layer filters answers to the
 *   requested type, so two real wildcard shapes read as "no wildcard": a zone whose wildcard
 *   is AAAA-only, and a `*.zone CNAME <dangling>` alias whose A answer carries only the
 *   CNAME. `check_ns` now reads RAW answers — the one A query it already issues also settles
 *   the CNAME shape, and a second AAAA query is spent ONLY when that answer came back
 *   completely empty (serial and conditional: +1 subrequest on zones with no A wildcard,
 *   none on a wildcard zone). `rawQueryDNS` stays OPTIONAL; a consumer that omits it
 *   (bv-web-prod calls `checkNS` from the vendored tarball) keeps the historical A-only path
 *   verbatim and re-grades identically to today.
 *   ⚠️ The `check_ns` half MOVES SCORES, on a population this repo has NOT measured. A
 *   newly-detected wildcard is the EXISTING `medium` "Wildcard DNS detected" finding at its
 *   existing −15 penalty, so `ns` goes 100 → 85, and it also SUPPRESSES the clean
 *   "Nameservers properly configured" finding (emitted only when nothing else fired).
 *   DOWNWARD only, and only for zones that genuinely answer for arbitrary names in a family
 *   the old canary could not see. Prevalence of AAAA-only and dangling-CNAME wildcards is
 *   UNMEASURED — the defect made those zones indistinguishable from wildcard-free ones, so
 *   the corpus cannot size it. No finding title, severity, weight, tier, grade band,
 *   `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed; the
 *   finding gains only a `wildcardFamily` metadata field ('a' | 'aaaa' | 'cname').
 *   The `check_zone_hygiene` half is SCORE-NEUTRAL by construction. An AAAA-only wildcard
 *   now yields a distinct `detected_ipv6` canary outcome that emits ONE `info` finding
 *   (0 penalty) and WITHHOLDS the clean "No sensitive subdomains resolve publicly" verdict,
 *   which an IPv4-only sweep cannot support on such a zone. Deliberately NOT routed through
 *   the `inconclusive` / `checkStatus: 'error'` abstention lane: the A sweep genuinely ran
 *   and an AAAA wildcard cannot fabricate an A answer, so every IPv4 hit stays REAL evidence
 *   — it keeps its scored `medium` and its place in the "Excessive exposure" count. The
 *   status is distinct rather than a `family` flag on `detected` precisely so
 *   `isWildcardSynthetic` never compares a hit's IPv4 answers against v6 addresses, which
 *   would fold a real hit into nothing and silently downgrade a genuine `medium`.
 *   `check_zone_hygiene` is `scanIncluded: false` and absent from `CHECK_DISPATCH`, so its
 *   extra canary query is direct-call latency, never scan budget, and its category score
 *   never reaches `computeScanScore`. `absent` / `detected` / `inconclusive` paths are
 *   byte-identical.
 * - 1.29.0 — `check_mx` names a loopback MX instead of mislabelling it (#944, dns-checks
 *   1.41.0). Loopback exchanges (`localhost`, `localhost.localdomain`, `*.localhost`,
 *   127.0.0.0/8, `::1`) now emit ONE `medium` "MX points at localhost" finding recommending
 *   the RFC 7505 `0 .` form. SCORE-NEUTRAL on the measured population by construction: the
 *   loopback records are EXCLUDED from the IP-target and dangling-MX passes, so the new
 *   finding REPLACES the `medium` those would have emitted rather than stacking with it
 *   (measured counterfactual: 80 shipped, 65 if it stacked with dangling, 50 with a third
 *   medium — `mx` has no severity cap, so stacking here is a real hazard).
 *   Deliberately NOT classified as an RFC 7505 null MX — this is the recorded Option A
 *   decision. `isNullMxRecord` is unchanged and stays RFC-7505-only, `controlPresent` stays
 *   `true`, and `scan_domain`'s non-mail downgrade does NOT fire, so no domain flips to the
 *   non-mail wording or severities. Measured exposure: 0/992 of a stratified Tranco-1000
 *   corpus and 15/29,385 (0.051%) of a 29,780-domain sample, ALL of them the identical
 *   string `0 localhost.` — an operator reaching for RFC 7505 and missing, which is why the
 *   honest output is a finding that says so rather than a silent reclassification that hides
 *   the mistake.
 *   Why this is still a policy move despite being score-neutral today: it is a NEW detection
 *   family. Current behaviour on these domains is a `medium` "Dangling MX record" that only
 *   fires because Cloudflare and Google both NXDOMAIN `localhost`; RFC 6761 permits a
 *   recursive resolver to answer `localhost` → 127.0.0.1, and on such a resolver the domain
 *   scores 95 with no finding at all. The dedicated finding makes the verdict
 *   resolver-independent, which moves the score on that vantage.
 *   `map_supply_chain` (display-only, unscored) no longer emits a bogus
 *   `trustLevel: critical` `localhost` email-receiving provider row, and notes the condition
 *   as a `low` `loopback_mx` signal. No weight, tier, grade band, `SEVERITY_PENALTIES` entry,
 *   missing-control rule or profile-detection rule changed.
 * - 1.30.0 — `check_subdomain_takeover` abstains when a CNAME TARGET query throws, instead of
 *   scoring it (#983, dns-checks 1.45.0). The inner catch in `subdomain-takeover-analysis.ts`
 *   emitted a `high` "CNAME resolution failed: <fqdn> → <cname>" whose only evidence token is
 *   `cname_target_resolution_error` — a thrown query, the same transport-failure class #948
 *   already abstains for one level up. Knowing a subdomain points at a takeover-prone service
 *   is not knowing whether that service still holds the name; the target's own resolution is
 *   the sole discriminator between a dangling record and a healthy one, and it is exactly
 *   what failed. Because `subdomain_takeover` is in `PROFILE_CRITICAL_CATEGORIES` for all six
 *   profiles, a resolver blip on one A query took a critical category down on evidence that
 *   was never collected.
 *   SCORE-BEARING, UPWARD ONLY, and only on scans that hit the thrown-target path. The
 *   finding drops `high` → `info` (−25 → 0) and gains `inconclusive: true` +
 *   `errorKind: 'dns_error'`; it deliberately does NOT gain `missingControl`, because nothing
 *   was measured (#638 law). Its TITLE and evidence token are unchanged, so
 *   `parseTakeoverTarget` in `src/lib/brand-audit-registrar-deepscan.ts` still recovers the
 *   FQDN — that consumer skips `info` findings, which is the intended new behaviour: an
 *   unresolvable probe does not belong in a dangling-DNS inventory.
 *   The subdomain is also folded into the #948 unmeasured set, so a sweep in which EVERY
 *   probe failed this way now routes to the `checkStatus: 'error'` abstention (category
 *   excluded from scoring, `partial: true`, not cached) rather than returning a confident
 *   verdict. When other probes did answer, the clean "No dangling CNAME records found"
 *   verdict still stands and carries `subdomainsUnmeasured`, so the scope of the claim stays
 *   auditable. No weight, tier, grade band, `SEVERITY_PENALTIES` entry, missing-control rule
 *   or profile-detection rule changed.
 * - 1.31.0 — the `check_ns` wildcard canary stops skipping its AAAA probe on an A answer it
 *   could not classify (#1008, dns-checks 1.46.0). The probe was gated on
 *   `aAnswers.length === 0`, which conflates "nothing came back" with "nothing came back that
 *   this check reads". A DNAME chain produces the second shape — records that are neither
 *   A(1) nor CNAME(5) — so `wildcardFamily` stayed null AND the AAAA query was never spent,
 *   and an AAAA-only wildcard behind such a zone was never looked for. The gate now tests
 *   classification rather than length, which also matches `probeNameserverReachable`, whose
 *   own A-then-AAAA fallthrough has always been written that way.
 *   SCORE-BEARING, DOWNWARD, on a population measured as vanishingly small. It is a
 *   previously-unreachable case of an EXISTING detection, not a new family: the finding,
 *   its `medium` severity and its `wildcardFamily: 'aaaa'` metadata are byte-identical to
 *   what #942 (model 1.28.0) already emitted for an empty A answer. Only the set of zones
 *   that reach it grows. The shape is narrow because RFC 6672 has the responder synthesize
 *   a CNAME beside the DNAME, and that synthesized record hits the CNAME branch already —
 *   the gap is the responder that omits it for a client presumed to understand DNAME.
 *   Subrequest cost is unchanged for every zone previously probed and +1 only for the DNAME
 *   shape that previously got no second probe at all; `ns` remains not a
 *   bounded-parallelism candidate. No weight, tier, grade band, `SEVERITY_PENALTIES` entry,
 *   missing-control rule or profile-detection rule changed.
 * - 1.32.0 — two changes in one wave (dns-checks 1.47.0). (1) `check_subdomain_takeover` models
 *   the A/AAAA takeover vector (#973): an A/AAAA-only host in the already-enumerated sweep now
 *   gets the same HTTP-body fingerprint probe as a CNAME host, matched against a verbatim
 *   Cloudways unmapped-domain fingerprint; a match is `high`, as for the CNAME vector. A failed
 *   A/AAAA query abstains (`inconclusive`), never `missingControl`. SCORE-BEARING, DOWNWARD, on
 *   domains matching that fingerprint only. Inside `scan_domain` the A/AAAA vector is sampled on at most 2 swept
 *   subdomains (AAAA only when A is empty) to stay under the scan DNS-query guard; the direct
 *   tool sweeps every subdomain. (2) `check_ssl` and
 *   `check_http_security` abstain when the probe is answered with a block-shaped status
 *   (401/403/429/202/5xx or no response) instead of scoring that answer as the site's real page
 *   (#972): the category routes to `checkStatus: 'error'` and is excluded from scoring.
 *   SCORE-BEARING, UPWARD on affected scans (false header/HSTS/redirect findings removed). No
 *   weight, tier, grade band, `SEVERITY_PENALTIES` entry, missing-control rule or
 *   profile-detection rule changed.
 * - 1.33.0 — `check_subdomain_takeover`'s A/AAAA vector now matches the live Cloudways edge
 *   (#973 reopen, dns-checks 1.48.0). That edge answers a bare 403 whose whole body is an iframe
 *   to a Cloudways-hosted maintenance page, so the 1.32.0 text fingerprint never matched; the
 *   verbatim iframe `src` marker is now a second fingerprint. When the HTTPS leg throws (other
 *   than a TLS altname mismatch, which is already its own signal) the vector retries over plain
 *   HTTP with its own timeout. SCORE-BEARING, DOWNWARD, only on domains serving that edge. Same
 *   scan sample cap; no DoH query added. No weight, tier, grade band, `SEVERITY_PENALTIES`
 *   entry, missing-control rule or profile-detection rule changed.
 * - 1.34.0 — `check_subdomain_takeover`'s fingerprint probe treats a Cloudflare-edge synthetic
 *   525/526 on the HTTPS leg as a failed leg (#973 second reopen, dns-checks 1.49.0). In
 *   production the edge answers a broken-certificate origin with its own 526 page instead of
 *   rejecting, so the 1.33.0 plain-HTTP fallback never ran. The A/AAAA vector now falls back to
 *   HTTP and the CNAME vector abstains, as for a rejected fetch. SCORE-BEARING, DOWNWARD, only on
 *   domains serving the Cloudways edge behind a broken certificate. No DoH query added. No
 *   weight, tier, grade band, `SEVERITY_PENALTIES` entry, missing-control rule or
 *   profile-detection rule changed.
 * - 1.35.0 — scored correctness no longer depends on the English wording of a finding
 *   (story US-2, the audit-remediation wave). `metadata.missingControl` is now authoritative
 *   in BOTH directions via `declaredMissingControl()`; only an UNDECLARED finding falls
 *   through to the prose regex. `check-dnssec.ts` states `{ penaltyOverride: 40,
 *   missingControl: false }` structurally, replacing a comment that made the score depend on
 *   a copywriting constraint — on the pre-fix tree, rewording that detail scored the category
 *   0 instead of 60, capping whole domains at grade D. The `'among tested selectors'` literal
 *   is deleted from `inferFindingConfidence`; it was measured DEAD for scoring across all 471
 *   `createFinding` sites in both trees, so its removal moves nothing.
 *   SCORE-BEARING, DOWNWARD, and ONLY here: the email bonus now requires affirmative DKIM
 *   evidence (`controlPresent === true`). Capped at 5 points, only for `mail_enabled` /
 *   `enterprise_mail` profiles that also pass `spfStrong` and `dmarcPresent` and whose dkim
 *   result has `controlPresent === false`. `dkim` keeps its graded 50, sets no
 *   `missingControls` key and arms no ceiling. Abstention was rejected because the selector
 *   probes ANSWER (a real bounded measurement, and abstaining would arm the transient retry
 *   and block caching on every DKIM-less domain); zeroing was rejected because DKIM is
 *   inferred and "not discovered" is not "absent".
 *   MEASURED 2026-09-20, n=1954 scored domains (Tranco JZNVY: 992 from ranks 1-1000, 962
 *   sampled uniformly from 1001-1e6, seed 20260920). The honest single figure:
 *   ⚠️ **24.3% of old-rule bonus RECIPIENTS lose the bonus** (154/634, 95% CI 21.1-27.8) —
 *   about one in four. Quote that, not the 7.9% share of ALL scanned domains whose score
 *   moves: 7.9% reads like the withdrawn "~5-15%" while meaning something different.
 *   `P(dkim.controlPresent === false)` is 54.4% overall [52.2-56.6].
 *   The loss is 2, 3 or 5 by DMARC score and `clampPercent` and both ceilings absorbed
 *   NOTHING — 154/154 realized exactly, mean drop 0.273 pts across all scored domains, zero
 *   upward moves, zero movement on any non-mail profile (the strictly-downward property
 *   confirmed empirically, not just structurally). 2.9% of scanned domains cross a NIST
 *   6-band `displayGradeFor` boundary (56/1954; B->C x34, A->B x15, A+->A x6, C->D x1; no F).
 *   ⚠️ An earlier draft estimated ~5-15% citing `reference_scoring-corpus-1000-2026-08.md`.
 *   That memory carries no DKIM presence statistic at all; the citation did not support the
 *   claim and was withdrawn before measurement. The measured 54.4% did land inside the
 *   45-60% band implied by that memory's dkim mean of 69.4 against the floor of 50.
 *   ⚠️ `enterprise_mail` is the LEAST affected mail profile, not the most: 11.6% of its
 *   recipients lose the bonus vs 44.3% for `mail_enabled` (same sign in both cohorts
 *   independently). The provider-implied branch at `check-dkim.ts:97-108` is real — 35 of
 *   the 48 enterprise_mail `controlPresent:false` domains hit it — but it does not scale,
 *   because the standard Google/M365 selectors are already in the probe wordlist, so 89.7%
 *   of that cohort is discovered and reads true. A prior reading that this concentrates on
 *   enterprise customers was refuted with the sign inverted; its boundary-proximity half
 *   does hold (42.0% of enterprise_mail sits within 5 pts above an 80/90 line vs 12.3%).
 *   ⚠️ Re-measuring this: read `dkim.controlPresent`. The dkim category score is 0 on 1 of
 *   1954 domains, so a `score > 0` test reports 99.9% presence against a measured 45.6% —
 *   the DNSSEC `> 60` trap again. 47 domains read `controlPresent:false` at a dkim score
 *   >=75, nine of them at a full 100. `passed` and `score` are both unusable here. Note
 *   `check-dkim.ts:510` is `foundSelectors.length > 0 && hasValidKey`, so a found-but-revoked
 *   key also reads false (google.com is exactly that: dkim 75, bonus 3->0, 84->81).
 *   Also in this wave, NOT score-bearing but the LARGEST customer-visible change here: the
 *   maturity ladder, cohort statistics, `compare_baseline` and `format-report` stop reading
 *   `passed` as "control exists" and use `isSatisfiedControl()` / `dmarcPolicyTag()`. No
 *   score moves, but `isSatisfiedControl` rejects a result carrying a high finding and an
 *   unsigned zone emits one, so `hasDnssec` flips true→false for the ~93% of domains
 *   measured unsigned (`hasCaa` for ~84%). `maturityStage` is PERSISTED per scan
 *   (`src/tenants/scan-snapshot.ts:61`) and rendered "N/4", so stored maturity trends take a
 *   step discontinuity at this version — a reporting artifact of the fix, not a regression.
 *   Also NOT score-bearing: the DoH RCODE is now surfaced so a SERVFAIL stops being recorded
 *   as a measured absence (additive; no check reads it yet); an SSL transport failure becomes
 *   an `info` abstention rather than a `critical` finding (the category was ALREADY excluded
 *   from scoring, so no score moves).
 *   No weight, tier, grade band, `SEVERITY_PENALTIES` entry or profile-detection rule
 *   changed. `NIST_GRADE_THRESHOLDS` untouched.
 * - 1.36.0 — `check_ssl` no longer scores a HEAD refusal as a missing control (#1086 / #1087,
 *   dns-checks 1.53.0). A HEAD 405 previously fell through to the "real page" branch and its
 *   header-free response manufactured a scored `No HSTS header`; blocked HEAD statuses (incl.
 *   405) now retry with GET via the shared `probe-fetch.ts` helper (same one `check-http-security`
 *   uses), and adopt it only when it is better evidence. An unrescued 405 now ABSTAINS
 *   (`checkStatus: 'error'`, excluded from scoring and renormalized). SCORE-BEARING, only on
 *   origins that refuse HEAD. No DoH query added. No weight, tier, grade band,
 *   `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
 * - 1.37.0 — `check_subdomailing`'s `probeIncludeDomain` no longer treats a THROWN DNS lookup as
 *   takeover evidence (#1103, dns-checks 1.53.3). Three sites previously fail-opened a resolver
 *   error/timeout into a scored finding: a thrown CNAME-target `A` lookup manufactured a
 *   `critical` `dangling_cname`, a thrown per-NS `A` lookup manufactured a `high` `dangling_ns`,
 *   and a thrown TXT lookup manufactured a `low` `void_include`. Only an ANSWERED-EMPTY (`[]`)
 *   lookup is now evidence of non-resolution; a throw surfaces as `unmeasured` and produces no
 *   finding. When every include in a chain is unmeasured, `check_subdomailing` now ABSTAINS
 *   (`checkStatus: 'error'`, excluded from scoring) instead of asserting a clean verdict, matching
 *   the `check_subdomain_takeover` precedent (#956/#1006); when some but not all are unmeasured,
 *   the clean summary no longer claims every include "resolves correctly". SCORE-BEARING only on
 *   a domain whose SPF include chain hits a thrown DNS lookup during the probe phase. No weight,
 *   tier, grade band, `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule
 *   changed.
 * - 1.38.0 — Bug-hunt wave (Sidequest US-9, SQ-279..291; dns-checks 1.57.0). SCORE-BEARING in five
 *   ways, all fixes of fail-open behaviour. (a) `check_mx`, `check_ns`, `check_dane`, `check_caa`,
 *   `check_dnssec`, `check_dnskey_strength`, `check_lookalikes`, `check_cymru_asn`, `check_zone_hygiene`,
 *   `check_ptr`, `check_shadow_domains`, `check_resolver_consistency` and `resolve_spf_chain` now
 *   ABSTAIN (`checkStatus: 'error'`, excluded from scoring and renormalized) on a DoH SERVFAIL /
 *   REFUSED or a thrown lookup instead of certifying absence ("No MX", "No CAA", "lame delegation",
 *   "No DANE", "DNSSEC not enabled", "all resolvers agree") or setting `missingControl` on something
 *   nobody measured. (b) `src/tools/check-ns.ts` and `check-caa.ts` forward the DoH `Status`, which
 *   arms the lame-delegation `verified` claimability path (critical) that CHANGELOG 3.5x documented
 *   as designed but was unreachable in prod. (c) Non-mail downgrade adjusters clear `missingControl`
 *   when they rewrite a finding to not-applicable, so the category is no longer zeroed (web_only
 *   no-MX host: SPF missing 85→90, SPF+DMARC missing 79→90; scores only move UP). (d) DMARC multi-
 *   record TXT strings are parsed separately (no `p=rejectother`), the SPF `ptr` mechanism is matched
 *   as a term, and a first-party `_spf.<zone>` include is not a shared platform. (e) CSP
 *   `'unsafe-inline'` is inert beside a nonce/hash/`'strict-dynamic'`, HSTS without `max-age` is a
 *   medium finding (was silent), NS provider diversity groups by registrable domain, Render/Fastly
 *   takeover fingerprints are gated on status + headers. The maturity ladder reads the DMARC policy
 *   from structured metadata (malformed DMARC: Hardened→Basic). No weight, tier, grade band,
 *   `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
 * - 1.39.0 — `check_mx` no longer counts a syntactically invalid MX exchange (`MX 300 ~.`, `10 *.`;
 *   RFC 1123 label syntax, underscore deliberately excluded pending a corpus measurement) as a present
 *   mail control (#1114, dns-checks 1.58.0). An all-invalid MX set now takes the no-MX SPF-context
 *   verdict (`controlPresent: false`) plus one `info` "Invalid MX exchange" finding; in a mixed set the
 *   invalid records are excluded from the "MX records found" count and from the IP-target, dangling and
 *   single-MX passes, so garbage can no longer surface as "Dangling MX record". SCORE-BEARING only for
 *   domains publishing an invalid exchange: `controlPresent` flips to false there, which downgrades the
 *   mail-enabled severities of dependent checks (DKIM, MTA-STS, BIMI), and a mixed set may gain the low
 *   "Single MX record". The SQ-279 inconclusive-rcode abstention branch is untouched. No weight, tier,
 *   grade band, `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
 * - 1.40.0 — Fail-open scanner wave (Sidequest SQ-307..312, issues #1196–#1202; dns-checks 1.59.0).
 *   SCORE-BEARING in two places. (a) `check_subdomailing` treats an SPF `include:`/`redirect=` target
 *   containing an RFC 7208 §7 macro (`%{…}`, `%%`, `%_`, `%-`) as an unexpandable template: it is not
 *   probed, not scored `void_include`, and does not consume a TXT lookup (#1200). A chain with a template
 *   beside literal includes loses a `low` penalty it never earned (95 → 100); a chain whose ONLY include
 *   is a template (the Proofpoint hosted-SPF shape) now ABSTAINS (`checkStatus: 'error'`, excluded from
 *   scoring and renormalised) instead of scoring 95. (b) Standalone `check_lookalikes` (`scanIncluded:
 *   false`, so `scan_domain` is unchanged): `mailgun.org` leaves `DISPOSABLE_MX_PROVIDERS` (#1198), so a
 *   mail-capable lookalike fronting Mailgun drops HIGH → MEDIUM; a tri-state `webPresence` reading lets a
 *   lookalike on parking infrastructure or a wildcard zone corroborate as `parked`, so a mail-capable
 *   parked lookalike rises MEDIUM → HIGH (#1202). Also in this wave but score-neutral: `check_dbl`,
 *   `brand_audit_single` and `check_resolver_consistency` abstain instead of passing on stubbed, handed-off
 *   or below-quorum measurements (intelligence-only categories), and `check_subdomain_takeover` stamps its
 *   sweep denominator. No weight, tier, grade band, `SEVERITY_PENALTIES` entry, missing-control rule or
 *   profile-detection rule changed.
 * - 1.41.0 — MTA-STS `*.` wildcard matches exactly ONE label (RFC 8461 §4.1; Sidequest SQ-483, US-16;
 *   dns-checks 1.62.0). SCORE-BEARING, direction DOWN: a policy `mx: *.example.com` no longer covers a
 *   multi-label MX such as `a.b.example.com`, so that MX raises the existing HIGH "MTA-STS policy does
 *   not cover MX host" finding. Domains whose wildcard only covered multi-label MX hosts lose that
 *   coverage; domains with single-label coverage are unchanged. The same release adds six NON-SCORING
 *   categories (`web_content`, `csp_quality`, `hsts_preload`, `http_redirect`, `security_txt`,
 *   `cert_posture`) behind the NON_SCORING_CATEGORIES engine filter; they carry zero weight and a result
 *   in one is byte-identical to its absence in the score. No weight, tier, grade band,
 *   `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
 * - 1.42.0 — Worker `scan_domain` downgrades unverifiable/revoked DKIM findings to info when both
 *   no inbound mail and an SPF no-send policy are observed (SQ-535, 2026-11-02). SCORE-BEARING,
 *   direction UP where DKIM has nonzero weight: report-level N/A does not remove the category from
 *   canonical scoring. A synthetic real-check/post-processing fixture auto-detects `non_mail` and
 *   moves DKIM 75 → 100 and overall 81/B → 90/A. Default `web_only` DKIM weight is zero, so that
 *   profile's overall score is unchanged. Usable keys and domains that receive or authorize mail
 *   keep their existing findings. No package check, weight, tier, grade band or profile detector
 *   changes; dns-checks shipping inputs and its independent package/corpus versions are unchanged.
 * - 2.0.0 — Scoring 2.0 package (US-17 B1, @blackveil/dns-checks 2.0.0). SCORE-BEARING, both
 *   directions. (a) The binary hardening tier is retired: every former hardening category (dane, ptr,
 *   bimi, tlsrpt, txt_hygiene, mx_reputation, srv, zone_hygiene, brand_discovery, dnskey_strength)
 *   is now `protective`, and the default `tierSplit` is core 75 / protective 25 / hardening 0 (the
 *   `hardening` key stays on the published ScoringConfig). Removes the pass-count divisor that let
 *   one extra roster check re-divide every other check's share. (b) Mail profiles (mail_enabled,
 *   enterprise_mail) weigh tlsrpt 2 and dane 2; ptr, dnskey_strength, bimi, txt_hygiene,
 *   mx_reputation, srv, zone_hygiene and brand_discovery are 0, so the MCP's two extra checks (ptr,
 *   dnskey_strength) cannot move its score relative to the web product's 17-check roster. web_only,
 *   non_mail and minimal weigh every moved category 0. authoritative_dns_infra keeps its existing
 *   importances (zone_hygiene 10) and raises dnskey_strength 0 -> 2. (c) lookalikes and
 *   shadow_domains are importance 0 in every profile. (d) Default `criticalOverallPenalty` 15 -> 0
 *   and `emailBonusFull/Mid/Partial` 5/3/2 -> 0; the keys and code paths remain and an explicit
 *   override still applies. `criticalGapCeiling` (64) and `partialEnforcementCeiling` (94) are
 *   unchanged, so a verified missing DMARC control still caps at 64.
 * - 2.1.0 — Check-input corrections (Sidequest SQ-556, US-18; dns-checks 2.1.0). SCORE-BEARING, mostly
 *   UP. (a) `check_spf` resolves the DMARC context its trust-surface aggregate is graded against through
 *   `checkDMARC`'s own RFC 9989 §4.10 tree walk: a subdomain with no `_dmarc` record of its own now reads
 *   its organisational domain's effective policy (`sp=`, else `p=`) instead of "missing". Inheriting
 *   `p=reject` at pct=100 (or strict alignment on both aspf/adkim) no longer corroborates, so the "SPF
 *   trust surface: N shared platforms" aggregate drops `high` -> `info` (spf +25); inheriting `p=none`
 *   moves the `~all` finding from `low` to the `info` monitoring variant. (b) A SERVFAIL/REFUSED (or
 *   thrown) DMARC lookup at any walk step is UNMEASURED (`dmarcPolicy: 'unknown'`, no corroboration)
 *   rather than "missing", so it no longer escalates the aggregate. (c) SPF lookup budget: `redirect=`
 *   beside an `all` mechanism is ignored (RFC 7208 §6.1) — neither counted nor followed, matching
 *   `resolve_spf_chain` — which can clear a `high` "Too many DNS lookups" / "lookup budget near limit".
 *   (d) `check_tlsrpt` selects `v=TLSRPTv1` records individually (RFC 8460 §3) instead of joining the
 *   RRset: an unrelated TXT record no longer corrupts `rua=` (can clear a `medium` invalid-URI finding);
 *   two TLS-RPT records report only the `low` "Multiple TLS-RPT records" (no rua read, no "configured").
 *   DOWN only for a TLS-RPT record split across separate RRs (non-conformant), which now reads as its
 *   first RR alone. (e) DKIM: the 3072-bit SPKI header is recognised and the header-less length
 *   heuristic has a 3072 band (460–599 chars); complete keys stay `info`, but a TRUNCATED 3072-bit key
 *   is now `high` "malformed" like 2048/4096 instead of a heuristic 512/1024/2048 estimate. The
 *   affected populations are UNMEASURED against the corpus. No weight, tier, grade band,
 *   `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
 * - 2.2.0 — Unanswered lookups abstain instead of scoring (Sidequest SQ-573, US-20; dns-checks 2.2.0,
 *   which also carries the 2.1.1 `http_security` change that shipped without a model bump). SCORE-BEARING,
 *   direction UP or neutral for the affected domains: a category whose evidence never arrived is now
 *   EXCLUDED and renormalised (shown n/a) where it was scored before. (a) `dane_https`, `svcb_https` and
 *   `ptr` read a SERVFAIL/REFUSED answer (HTTP 200, empty answer set, failure only in the DoH `Status`) as
 *   "record absent": "No DANE TLSA for HTTPS" and "No HTTPS record found" (`low`, score 95) and PTR's
 *   "not applicable (no inbound mail)" / "Mail server IPs unresolved" now abstain (`checkStatus: 'error'`,
 *   `inconclusive` + `errorKind: 'dns_error'`, never `missingControl`). PTR does so for an unanswered MX
 *   lookup and for an unanswered A lookup of every mail host. `dane_https` and `svcb_https` carry nonzero
 *   importance in most profiles, so their exclusion can move the overall score; `ptr` and `bimi` are
 *   importance 0 in every profile, so for them only the category result changes. (b) `bimi`: a published BIMI record whose
 *   `_dmarc` lookup was unanswered was reported "BIMI record ineffective (DMARC not enforcing)" (`medium`,
 *   `missingControl`); it now carries an info "BIMI DMARC prerequisite not determined" and no
 *   `controlPresent` claim, and an absent BIMI record no longer asserts the DMARC state. (c) `http_security`
 *   (dns-checks 2.1.1, #1404): an HTTP status 0 or 5xx answer is now unmeasured and excluded, where it was
 *   scored before. NOERROR-empty and NXDOMAIN answers keep their existing findings and scores exactly. The
 *   affected populations are UNMEASURED against the corpus; no frequency is claimed. No weight, tier, grade
 *   band, `SEVERITY_PENALTIES` entry, missing-control rule or profile-detection rule changed.
 * - 2.3.0 — Optional DMARC failure reporting is advisory, not a penalty (dns-checks 2.3.0).
 *   SCORE-BEARING, direction UP only, same shape as the 1.15.0 `aspf=r` reclassification. (a) "No
 *   forensic reporting configured (ruf= absent)" — emitted when `rua=` is published and `ruf=` is not —
 *   is a severity reclassification `low` → `info`, so it no longer carries the −5 low penalty: +5 on the
 *   `dmarc` category for every domain that publishes aggregate reporting without a forensic address.
 *   `ruf=` is an optional tag; a forensic report carries headers and content from a real failed message,
 *   so declining to receive them is a legitimate privacy choice, and the old rule charged a domain for
 *   making it. Our own production domains publish no `ruf=` by decision and were scored down for it by
 *   our own scanner. (b) "Limited DMARC failure reporting coverage" (`fo=0`) stays `low` when a `ruf=`
 *   address is published and becomes `info` when none is: `fo=` only selects which failure reports go to
 *   the `ruf=` address, so without one the tag has no effect. A record with `rua=`, `fo=0` and no `ruf=`
 *   therefore moves +10. Six DMARC parity fixtures moved up by exactly 5 (strict `p=reject` + `rua=` is
 *   now 100; `p=none` stays 0 — the missing-control zeroing is untouched). Both finding titles are
 *   unchanged (downstream consumers match them). "No aggregate reporting" (`rua=` absent, medium) and
 *   the medium invalid-`ruf=`-URI and invalid-`fo=` findings are unchanged. The affected population is
 *   UNMEASURED against the corpus. No weight, tier, grade band, `SEVERITY_PENALTIES` entry,
 *   missing-control rule or profile-detection rule changed.
 * - 2.4.0 — HTTPS DANE is not applicable to a domain with no web address (dns-checks 2.8.0).
 *   SCORE-BEARING, direction UP only. When the A lookup and a confirming AAAA lookup both CONCLUDE
 *   (NOERROR or NXDOMAIN) with no address, `check_dane_https` does not send the TLSA lookup and
 *   returns a completed `info` "DANE for HTTPS not applicable (no web address)" (score 100,
 *   `recordPresent` undefined) in place of "No DANE TLSA for HTTPS" (`low`, 95): +5 on `dane_https`
 *   for every domain with no A and no AAAA record. Domains whose TLSA lookup used to time out (some
 *   parked-domain nameservers never answer it) move from excluded/incomplete to completed at 100.
 *   `dane_https` has importance 2 in mail_enabled, enterprise_mail, non_mail and web_only and 0 in
 *   minimal and authoritative_dns_infra, so the overall score moves only through that weight. A thrown
 *   or SERVFAIL/REFUSED A or AAAA lookup, an answer with no `Status`, or a domain with any address
 *   keeps the TLSA lookup and today's result. The same release stops sending DNSSEC's NSEC3PARAM
 *   lookup when DNSKEY and DS are both empty; that part is score-neutral. The affected population is
 *   UNMEASURED against the corpus. No weight, tier, grade band, `SEVERITY_PENALTIES` entry,
 *   missing-control rule or profile-detection rule changed.
 * - 2.5.0 — The takeover check covers more provider aliases and sweeps certificate-index names (dns-checks 2.10.0).
 *   SCORE-BEARING, BOTH directions. UP: an Azure alias whose owner published an `asuid` verification
 *   record moves high to low (medium to low for a Container Apps name with a provider-assigned
 *   environment ID; a stale record, not a takeover); a Traffic Manager name that does not
 *   answer moves high to medium; a target under a suffix that answers made-up names or returns empty
 *   answers (for example zendesk.com) moves high to info, reported as not assessed by DNS and kept out of
 *   the verdict. DOWN: aliases under azure-api.net are newly detected (high, or low when the owner
 *   published an `apimuid` or `asuid` record); Salesforce Sites and ARIS cloud aliases are newly
 *   detected (medium operational drift); and up to 100 names from the certificate index are swept in
 *   addition to the built-in names, so an alias only certificates know about can now be found. The
 *   same release adds a `verdict` field to every check result; it is derived from completion status and findings and moves no score. The affected
 *   population is UNMEASURED against the corpus. No weight, tier, grade band, `SEVERITY_PENALTIES`
 *   entry, missing-control rule or profile-detection rule changed.
 * - 2.6.0 — DMARC policy selection follows the version grammar in RFC 9989 §§4.7–4.10 (dns-checks 2.11.0).
 *   The tag name allows either case and horizontal whitespace around the equals sign. The value must
 *   be exactly DMARC1. The same selector governs DMARC, SPF context, the BIMI prerequisite and
 *   organizational-domain discovery. Synthetic DMARC category scores move in both directions.
 *   A spaced version with p=quarantine rises from 0 to 65, while a lowercase value or DMARC10 with
 *   p=reject falls from 75 to 0 when no parent policy applies. Ignored records no longer mask a
 *   valid version or prevent parent lookup. With conflicting DMARC records, SPF and BIMI now
 *   recognize no valid policy regardless of record order. In the soft-fail SPF fixture the score
 *   is 95 in both orders and the BIMI fixture scores 0. A shared SPF delegation with conflicting
 *   records has no DMARC protection. BIMI reads the parsed p tag, including p = reject, and ignores
 *   other tags containing p=reject. Population impact is UNMEASURED against the corpus.
 *   No scoring weights, severity penalties, thresholds or profile rules changed.
 * - 2.7.0 — A wildcard DKIM revocation record is read as one record (dns-checks 2.12.0). When a
 *   made-up selector name answers with an empty p= tag, selectors whose only finding is a revoked
 *   key no longer each raise a "Revoked DKIM key" finding. That includes a selector publishing its
 *   own revoked record, which reads the same as the wildcard. Beside a working key they become one
 *   info finding, so the synthetic DKIM category score rises from 0 to 100. With no working key
 *   the single high finding and its score of 75 are unchanged. The change only removes or merges
 *   revoked-key findings; no DKIM category score fell in the cases tested, and overall scan scores
 *   were not compared. Population impact is UNMEASURED against the corpus. No scoring weights,
 *   severity penalties, thresholds or profile rules changed.
 * - 2.8.0 — A failed wildcard DKIM lookup no longer decides the DKIM score (dns-checks 2.13.0). A
 *   second made-up selector is looked up when the first cannot be read or is still running at half
 *   of the check's timeout, and the first readable answer counts. When neither can be read, a
 *   working key was found and at least as many selectors read as revoked as answered empty, the
 *   synthetic category score was 0 as a completed check. Now a key with a fault keeps that finding
 *   and, where a wildcard exists, scores as it does when the lookup works. With no such finding DKIM
 *   is not assessed and is excluded from scoring. With no working key the score of 75 is unchanged. A first lookup that
 *   is answered in time gives the same score as before. Population impact is UNMEASURED against the
 *   corpus. No scoring weights, severity penalties, thresholds or profile rules changed.
 * - 2.10.0 — A lookup the resolver could not answer no longer counts as a measured absence
 *   (dns-checks 2.15.0; 2.9.0 is skipped, no release carries it). SCORE-BEARING for affected names:
 *   a name with no NS records that resolves over IPv6 only is no longer called non-resolving
 *   (critical, 0) and reads as one that resolves over IPv4. With no NS records and a failed address
 *   lookup, `ns` is not assessed and is excluded from scoring. `caa` is not assessed when a parent
 *   lookup failed and no other parent publishes CAA. SERVFAIL and REFUSED answers no longer create
 *   SubdoMailing or DMARC report-authorisation findings. `subdomailing` is not assessed when the
 *   domain's own TXT lookup is unanswered, or when no include could be probed; a failed CNAME or NS
 *   lookup now leaves an include unprobed. An excluded category can move a score either way. The new SPF and web header findings carry
 *   no penalty. Population impact is UNMEASURED against the corpus. No scoring weights, severity
 *   penalties, thresholds or profile rules changed.
 * - 2.11.0 — A takeover sweep whose names all go unanswered is not a clean result (dns-checks
 *   2.16.0). SCORE-BEARING for affected names: a CNAME lookup answered SERVFAIL or REFUSED counts as
 *   not checked, as a lookup that throws already did. When no name could be checked,
 *   `subdomain_takeover` is not assessed and is excluded from scoring; it scored 100 before. A partly
 *   unanswered sweep keeps its score. The maturity stage now follows what is published (DMARC p=none
 *   with reports, open SPF, BIMI, web-only HSTS); stages move, scores and grades do not. Population impact is UNMEASURED against the corpus. No scoring
 *   weights, severity penalties, thresholds or profile rules changed.
 * - 2.12.0 — One failed lookup is not a fault (dns-checks 2.17.0). SCORE-BEARING for affected domains.
 *   (1) `dkim` with any unanswered selector lookup and no working key seen is not assessed and excluded
 *   from scoring; it scored 50, or 75 beside a revoked key. With a working key the score is unchanged. (2) `dane` and `dane_https`
 *   read a DNSSEC (AD) lookup answered SERVFAIL or REFUSED as not determined, not as unsigned. (3) A
 *   takeover alias target whose A lookup is answered SERVFAIL or REFUSED is not checked, not dangling.
 *   Each is asked once more first, unless the reply took over half a second. NXDOMAIN and empty NOERROR answers score as before. Population
 *   impact is UNMEASURED against the corpus. No scoring weights, severity penalties, thresholds or
 *   profile rules changed.
 * - 2.13.0 — DNSSEC is not scored as broken on one resolver's word. SCORE-BEARING for affected domains.
 *   (1) "DNSSEC chain of trust incomplete" (DS published, no DNSKEY) scores 0 only when a second resolver
 *   also sees no DNSKEY; a full scan did not ask one. With the keys found, the domain is scored as
 *   signed. (2) "DNSSEC validation failing" scores 0 only when both resolvers answer SERVFAIL for the
 *   zone; it also did so when both answered without the AD flag. Anything unconfirmed is not assessed
 *   and excluded. Scores move up only. Measured 2026-12-24: 1 of 171 well-known domains, scoring 87 or
 *   64 from scan to scan. No scoring weights, severity penalties, thresholds or profile rules changed.
 * - 2.14.0 — DKIM reads the exact RSA key size from the key itself (dns-checks 2.18.0). SCORE-BEARING
 *   for affected keys. Scoring model 2.7.1 (dns-checks 2.12.1) made the same change to the older
 *   2.7.0 line. A key of 1816 to 2047 bits (1992 to 2047 in the bare PKCS#1 encoding) was read as
 *   2048 and now raises the medium short-key finding. A key of 656 to 1023 bits (816 to 1023) was read
 *   as 1024 and now raises the critical weak-key finding. The ranges are for exponent 65537. As the
 *   only key, with no other finding, the first scores 85 instead of 100 and the second 60 instead of
 *   85. A key without a standard header whose text ends inside its modulus, and one that declares more
 *   than 16384 bits, are high. They were scored on the length of the text; alone they now score 75,
 *   where they scored 100, 85 or 60. When keys are found at more than one probed selector, short keys
 *   are grouped by severity and title instead of by size. With several keys a score can fall, rise or
 *   stay the same: at two selectors, 1024 and 2047 bits go from 85 to 70, 512 and 1023 bits from 45 to
 *   60, and 1536 and 2047 bits stay at 85. When the wildcard lookups fail, DKIM can be scored where it
 *   was not assessed, because the key now raises a finding. Population impact is UNMEASURED against the
 *   corpus. No scoring weights, severity penalties, thresholds or profile rules changed.
 * - 2.15.0 — HTTP security does not grade a refusal page reached through a redirect (dns-checks
 *   2.19.0). SCORE-BEARING for affected sites. When a site redirected and the page it led to refused
 *   HEAD, that page's own headers were graded: a strict refusal page passed, and a bare one scored 45
 *   with missing-header findings. If GET is refused there too, the category is now not assessed and
 *   excluded. The GET retry also keeps using GET through redirects, so a site that refuses only HEAD
 *   is graded on its real page, and one whose redirected GET fails to load is not assessed.
 *   Measured 2026-12-25 with dns-checks 2.11.0 from one home network: 33 of 139 graded results, out
 *   of 174 well-known sites, came from a refusal page. Overall score impact is UNMEASURED. No scoring
 *   weights, severity penalties, thresholds or profile rules changed.
 * - 2.16.0 — SPF that lets every server send through an include or redirect is reported like a direct
 *   `+all` (dns-checks 2.20.0). SCORE-BEARING for affected domains, downward only. An include or
 *   redirect that RFC 7208 evaluation takes to a `+all` raises the critical "Permissive SPF: +all"
 *   finding. Before, an include raised nothing and a redirect a low finding with no penalty, so both
 *   scored 100; each now scores 60 when there is no other finding. A failed lookup raises no such
 *   finding by itself, and no lookup was added. Population impact is UNMEASURED. No scoring weights,
 *   severity penalties, thresholds or profile rules changed.
 * - 2.17.0 — Four wrong scores in the SPF and takeover checks (dns-checks 2.22.0). SCORE-BEARING for
 *   affected domains, BOTH directions. The scores are for a domain with no other finding in that check.
 *   (1) `spf`: address ranges that cover every address of a family are as open as `+all` and score 60.
 *   DOWN: `ip4:0.0.0.0/0` or `ip6:::/0` from 75; `a/0`, `mx/0` or any of them behind an include or
 *   redirect from 100. UP: two halves from 50, four quarters from 0, a full range before `?all` from 35,
 *   because one critical finding replaces several. A record open over both families falls from 50 to 35.
 *   (2) `subdomain_takeover`, DOWN: a dead Azure name counts as owned only on App Service and only with
 *   a 64-digit verification ID. API Management, any other text, and most Container Apps names go from 95
 *   to 75; Container Apps names with a provider-assigned environment ID go from 95 to 85.
 *   (3) `subdomain_takeover`, UP: a host name that contains "altname" is no longer read as a certificate
 *   mismatch, 75 to 100. (4) `subdomain_takeover`, UP: an Azure site that resolves and says it is stopped
 *   is info, not a high takeover signal; one such name goes from 75 to 100. An SPF include or redirect
 *   that could not be read now makes the result `partial`; its score does not move. Population impact is
 *   UNMEASURED against the corpus. No scoring weights, severity penalties, thresholds or profile rules
 *   changed.
 * - 2.18.0 — `ssl` follows a redirect to its end and reads its steps as browsers do (dns-checks
 *   2.23.0). SCORE-BEARING for affected sites, BOTH directions. The scores are for the `ssl` category
 *   with no other finding.
 *   (1) DOWN: a later step to plain HTTP is found also when the first answer carries HSTS, 100 to 60,
 *   and so is a first step to a target in capitals (`HTTP://`).
 *   (2) Only 301, 302, 303, 307 and 308 are redirects. A 300, 305 or 306 is a page. UP: on the HTTPS
 *   address with an `http://` target, 60 to 100 with HSTS and 45 to 85 without. DOWN: on the plain
 *   address with an `https://` target, 100 to 85, and on the HTTPS address without HSTS, with a target
 *   that has it, 100 to 85.
 *   (3) UP: a 304 or 405 on the plain address is not assessed, and a redirect there to `HTTPS://` in
 *   capitals is a good one, 85 to 100 each.
 *   (4) Left out of the score: a 304 on the HTTPS address and, without HSTS on the first answer, a
 *   redirect that ends in 304 or 405 or on a port other than 443. The overall score can then move
 *   either way.
 *   The dns-checks changelog lists every case. Population impact is UNMEASURED. No scoring weights,
 *   severity penalties, thresholds or profile rules changed.
 * - 2.19.0 — Standalone `check_lookalikes` rates on evidence that supports the rating.
 *   SCORE-BEARING for that check only, UPWARD only; it is `scanIncluded: false`, so `scan_domain` scores
 *   and grades do not change. The scores are for one mail-capable lookalike with no other finding.
 *   (1) A wildcard zone alone no longer reads as `parked`, which reverses that part of 1.40.0: HIGH to
 *   MEDIUM, 50 to 70. A parking network's mail server or nameserver still gives HIGH.
 *   (2) A lookalike registered over two years ago whose likeness could be chance goes MEDIUM to LOW, 70
 *   to 90, when nothing rates it HIGH. An age that was not read lowers nothing. Nor does age lower a name
 *   whose own A or MX lookup failed, or one with a registry `transfer` event under 90 days old. With (1),
 *   50 to 90.
 *   Population impact is UNMEASURED. No scoring weights, severity penalties, thresholds or profile rules
 *   changed.
 */
export const SCORING_MODEL_VERSION = '2.19.0';

/** Marker returned for an unset / default (un-overridden) scoring config. */
const DEFAULT_CONFIG_MARKER = 'default';

/**
 * Recursively serialize a value with sorted object keys at every level, so that
 * two semantically-identical configs with different key ordering serialize
 * identically. `ScoringConfig` is nested (weights, profileWeights, thresholds,
 * grades, baselineFailureRates), so top-level-only sorting is insufficient.
 */
function stableStringify(value: unknown): string {
	if (value === null || typeof value !== 'object') {
		return JSON.stringify(value) ?? 'null';
	}
	if (Array.isArray(value)) {
		return `[${value.map((v) => stableStringify(v)).join(',')}]`;
	}
	const entries = Object.keys(value as Record<string, unknown>)
		.sort()
		.map((key) => `${JSON.stringify(key)}:${stableStringify((value as Record<string, unknown>)[key])}`);
	return `{${entries.join(',')}}`;
}

/** FNV-1a 32-bit hash over a string → short lowercase hex. Standalone (no side effects). */
function fnv1a(input: string): string {
	let hash = 0x811c9dc5;
	for (let i = 0; i < input.length; i += 1) {
		hash ^= input.charCodeAt(i);
		hash = Math.imul(hash, 0x01000193);
	}
	return (hash >>> 0).toString(16);
}

/**
 * Deterministic short hex fingerprint of the **effective** scoring config.
 *
 * Hash the parsed/merged config object (not the raw env string), so that an
 * equivalent override with different whitespace or key order yields the same
 * fingerprint, and even a partial override produces a distinct full-config hash.
 * An unset / `null` / `undefined` config returns the fixed `'default'` marker —
 * the only fallback, used by un-threaded or test callers. Note the production
 * scan paths always pass a fully-populated effective config (even with no
 * `SCORING_CONFIG` override, `parseScoringConfigCached(undefined)` yields the
 * full default config), so they emit a hex hash, never `'default'`.
 */
export function computeScoringConfigHash(config?: unknown): string {
	if (config === undefined || config === null) return DEFAULT_CONFIG_MARKER;
	return fnv1a(stableStringify(config));
}
