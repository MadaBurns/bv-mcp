// SPDX-License-Identifier: BUSL-1.1
/**
 * OSINT investigation tools — thin fail-soft proxies over bv-recon osint-worker workflows.
 *
 * One composition lives here rather than in bv2-recon: for a `deep_infrastructure`
 * investigation the REPORT also runs this Worker's own `discover_subdomains` for the
 * target (the cached, cooled-down crt.sh → Certspotter → owned-index CT ladder) and
 * attaches its result under `ctDiscovery`. bv2-recon's own CT leg is a crt.sh sample
 * with no cache and no account quota, by design (bv-web-prod
 * cloudflare/recon/src/osint/deep.ts) — the quota-aware ladder is THIS tool, and
 * bv2-recon is a pure receiver that never calls back here.
 *
 * The target is remembered at START time in the owner KV, because bv2-recon's status
 * route deliberately omits `query` (an investigationId must not be an id→target oracle
 * for any BV_RECON_KEY holder). It is read back only after the owner check passes.
 */
import { buildCheckResult, createFinding } from '../lib/scoring';
import { formatCoverageLine } from '../lib/ct-coverage';
import { sanitizeDomain, validateDomain } from '../lib/sanitize';
import { BLOCKED_HOSTS } from '../lib/config';
import { isPublicSmtpAddress } from '../lib/smtp-starttls-targets';
import { markUnmeasured } from '../lib/unmeasured-result';
import { createRejectedRequestBuilder } from './async-start-error-result';
import type { CheckResult, CheckCategory } from '../lib/scoring';
import {
	callReconInvestigateStart,
	callReconInvestigationStatus,
	callReconInvestigationReport,
	type ReconBinding,
	type ReconFailureReason,
	type ReconInvestigationType,
	type BindingDegradationSink,
} from '../lib/recon-binding';
import { discoverSubdomains, type DiscoverSubdomainsOptions, type SubdomainDiscoveryResult } from './discover-subdomains';

const CATEGORY = 'osint_investigation' as CheckCategory;

/** The `discover_subdomains` entry point, injectable so the composition is testable without CT I/O. */
export type DiscoverSubdomainsFn = (
	domain: string,
	certstream?: { fetch: typeof fetch },
	certstreamAuthToken?: string,
	options?: DiscoverSubdomainsOptions,
) => Promise<SubdomainDiscoveryResult>;

/** What the report needs to run `discover_subdomains` for a deep_infrastructure target. */
export interface CtDiscoveryDeps {
	certstream?: { fetch: typeof fetch };
	certstreamAuthToken?: string;
	certspotterToken?: string;
	/** The SCAN_CACHE namespace: shares the direct tool's fresh-window / last-known-good entries. */
	cacheKv?: KVNamespace;
	waitUntil?: (promise: Promise<unknown>) => void;
	/** Defaults to the real `discoverSubdomains`. */
	discover?: DiscoverSubdomainsFn;
}

export interface ReconToolOptions {
	reconBinding?: ReconBinding;
	reconAuthToken?: string;
	reconJobKv?: KVNamespace;
	principalId?: string;
	onBindingDegradation?: BindingDegradationSink;
	/** Present → a deep_infrastructure report composes `discover_subdomains` for its target. */
	ctDiscovery?: CtDiscoveryDeps;
}

function unprovisioned(detail: string): CheckResult {
	return markUnmeasured(
		buildCheckResult(CATEGORY, [createFinding(CATEGORY, 'OSINT investigation unavailable', 'info', detail, { unprovisioned: true })]),
	);
}

/**
 * Shared body of the two TRANSIENT unmeasured outcomes below (`notFound` and
 * `upstreamUnavailable`).
 *
 * Both stamp the `upstreamUnavailable` marker because that is the unmeasured-availability
 * vocabulary owned by `src/lib/unmeasured-result.ts`, and it is what makes `markUnmeasured` set
 * `checkStatus: 'error'` so no verdict is reported for a lane nothing was read from. The two are
 * told apart by `reconFailureReason` — ordinary metadata, greppable in a structured response and
 * in analytics — NOT by a new marker key: the marker set is that module's SSOT and is scope-
 * enforced by `test/audits/unmeasured-marker-scope.audit.test.ts`.
 *
 * `partial: true` is deliberate and load-bearing here (and deliberately ABSENT on the
 * structural-absence path `unprovisioned()`): the registry cache predicate is `(r) => !r.partial`
 * (`src/handlers/tools.ts`), so this keeps a transient condition out of the cache and lets the
 * next poll self-heal. A permanent deployment fact would gain nothing from cache suppression and
 * would just pay the service-binding round-trip on every call.
 */
function transientUnmeasured(
	marker: 'upstreamUnavailable' | 'upstreamNotFound',
	title: string,
	detail: string,
	meta: Record<string, unknown>,
): CheckResult {
	return {
		...markUnmeasured(buildCheckResult(CATEGORY, [createFinding(CATEGORY, title, 'info', detail, { ...meta, [marker]: true })])),
		partial: true,
	};
}

/**
 * The recon service answered DEFINITIVELY 404: the id is unknown or expired, or the caller raced
 * its own `*_start` and the investigation is not registered yet.
 *
 * Nothing was read, so the verdict is still withheld — but this is NOT an outage and must not be
 * reported as one, which is why it carries the distinct `upstreamNotFound` marker rather than
 * `upstreamUnavailable` (both are unmeasured; only one claims the service failed). The distinction is available because `callRecon*` returns a discriminated
 * `ReconOutcome` (`src/lib/recon-binding.ts`) instead of the former single `null`; upstream treats
 * a 404 as a data miss and stays silent rather than emitting a false binding degradation.
 *
 * Stays `partial: true` for the race case that `isRetryableReconFailure` classes retryable: an id
 * that 404s now may exist moments later, so this result must not be cached.
 */
function notFound(title: string, detail: string, meta: Record<string, unknown> = {}): CheckResult {
	return transientUnmeasured('upstreamNotFound', title, detail, { reconFailureReason: 'not_found', ...meta });
}

/**
 * The binding IS bound and the call still yielded no data: the credential was rejected
 * (`unauthorized`), the upstream returned some other non-2xx (`upstream_status`), a 2xx body
 * failed schema validation (`malformed`), or the fetch threw (`transport`). A watchlist refusal
 * (`target_not_authorized`) is a policy answer and an access refusal — see `targetNotAuthorized`.
 *
 * Those four are exactly what remains once `unbound`, `not_found` and `target_not_authorized` are excluded by the `reason`
 * type — they are routed to `unprovisioned()` and `notFound()` — so this prose no longer has to
 * hedge about the id being unknown or expired. That hedge existed only because `callRecon*` used
 * to collapse every condition into one `null`; it does not any more.
 *
 * Kept DISTINCT from `unprovisioned()` because the two states are opposites operationally:
 * unprovisioned is a permanent, structural fact about this deployment, while this is an upstream
 * condition that may resolve on the next poll. Reporting an outage as "not provisioned in this
 * deployment" — which is what this path did until #695 — tells an operator to go configure a
 * binding that is already bound.
 *
 * The specific `reason` rides along in metadata so an operator reading a structured response can
 * see WHY without a log dive: `unauthorized` means fix the credential, `target_not_authorized`
 * means authorize the target on the watchlist (the credential works), `malformed` means the
 * bv-recon response contract drifted, `transport`/`upstream_status` mean wait and re-poll.
 */
function upstreamUnavailable(
	reason: Exclude<ReconFailureReason, 'unbound' | 'not_found' | 'target_not_authorized'>,
	title: string,
	detail: string,
	meta: Record<string, unknown> = {},
): CheckResult {
	return transientUnmeasured('upstreamUnavailable', title, detail, { reconFailureReason: reason, ...meta });
}

/**
 * The recon watchlist refused the target (403 `target_not_authorized`): a permanent policy answer, so it
 * is an ACCESS REFUSAL (`src/lib/unmeasured-result.ts`), not an unmeasured outage. The dispatch chokepoint
 * surfaces it as `isError` and does NOT stamp `checkStatus: 'error'` — that is the retryable class and a
 * caller would loop on a refusal. The marker is set LAST so `meta` cannot overwrite it. `partial: true`
 * keeps it out of the cache so the target can be authorized and re-tried.
 */
function targetNotAuthorized(title: string, detail: string, meta: Record<string, unknown>): CheckResult {
	return {
		...buildCheckResult(CATEGORY, [
			createFinding(CATEGORY, title, 'info', detail, {
				reconFailureReason: 'target_not_authorized',
				reconUpstreamStatus: 403,
				...meta,
				targetNotAuthorized: true,
			}),
		]),
		partial: true,
	};
}

/**
 * Per-call-site prose for each way a recon call can come back without data. Written per call site
 * because "no such id" reads differently on a start (the route does not exist) than on a poll (the
 * investigation does not exist).
 */
interface UnavailableProse {
	/** No BV_RECON binding at all — a permanent fact about this deployment. */
	unbound: string;
	/** Upstream said 404 — a data miss, not a failure. */
	notFound: string;
	/** Bound, but the call failed: auth, non-2xx, contract drift, or transport. */
	upstream: string;
	/**
	 * 403 `target_not_authorized` — the recon watchlist refused the target. Optional: defaults to
	 * `TARGET_NOT_AUTHORIZED_PROSE`, which is target-agnostic and true at every call site.
	 */
	targetNotAuthorized?: string;
}

/** A policy decision, not an outage and not a credential problem (the key was accepted). */
const TARGET_NOT_AUTHORIZED_PROSE =
	'The recon service refused this target because it is not on the operator-authorized recon watchlist. This is a policy decision, not an outage or a credential problem — ask the operator to authorize the target. Nothing was read.';

/**
 * The single mapping from a `ReconFailureReason` to the result shape that is TRUE for it, so all
 * three tools stay in lockstep instead of each re-deriving the distinction inline.
 */
function reconUnavailable(
	reason: ReconFailureReason,
	title: string,
	prose: UnavailableProse,
	meta: Record<string, unknown> = {},
): CheckResult {
	if (reason === 'unbound') return unprovisioned(prose.unbound);
	if (reason === 'not_found') return notFound(title, prose.notFound, meta);
	if (reason === 'target_not_authorized') return targetNotAuthorized(title, prose.targetNotAuthorized ?? TARGET_NOT_AUTHORIZED_PROSE, meta);
	return upstreamUnavailable(reason, title, prose.upstream, meta);
}

const OSINT_OWNER_TTL_SECONDS = 24 * 60 * 60;
const SAFE_INVESTIGATION_ID = /^[A-Za-z0-9._:-]+$/;

/**
 * Wall-clock budget for the composed `discover_subdomains` call. The report tool already
 * spends two binding hops and sits under the handler's 28 s guillotine, so this is tighter
 * than the direct tool's 24 s: the ladder yields a partial (`countBasis: 'floor'`) rather
 * than taking the whole report down with it, and a second poll hits its 1 h fresh cache.
 */
const OSINT_CT_COMPOSE_BUDGET_MS = 16_000;
/** Names listed under `ctDiscovery.newHostnames`; the total is always carried beside it. */
const CT_COMPOSE_NEW_NAMES_MAX = 25;

function ownerKey(id: string): string {
	return `osint-investigation-owner:${id}`;
}

function targetKey(id: string): string {
	return `osint-investigation-target:${id}`;
}

/** Investigation types whose report composes `discover_subdomains` for the target domain. */
const CT_DISCOVERY_TYPES: ReadonlySet<ReconInvestigationType> = new Set<ReconInvestigationType>(['deep_infrastructure', 'supply_chain']);

interface RememberedTarget {
	type: ReconInvestigationType;
	domain: string;
}

/**
 * Run a KV write and retry it ONCE on failure; resolves whether either attempt succeeded. A single
 * transient KV error must not fail a start whose upstream job already exists (that job id would be
 * orphaned, never returned to the caller). Running the write inside a promise chain also turns a
 * synchronous throw into a retryable rejection.
 */
function putWithOneRetry(put: () => Promise<unknown>): Promise<boolean> {
	return Promise.resolve()
		.then(put)
		.catch(() => put())
		.then(
			() => true,
			() => false,
		);
}

/**
 * The domain worth remembering for CT discovery, or undefined. Only a syntactically valid,
 * sanitised domain of a deep_infrastructure investigation qualifies — the recon service accepts
 * IPs and org names for this type too, and `discover_subdomains` must never see those.
 */
function rememberableDomain(type: ReconInvestigationType, query: string): string | undefined {
	if (!CT_DISCOVERY_TYPES.has(type) || !validateDomain(query).valid) return undefined;
	try {
		return sanitizeDomain(query) || undefined;
	} catch {
		return undefined;
	}
}

/** The KV to write the target record to, or undefined when no write is possible (same guards as the owner record). */
function targetRecordKv(id: string | undefined, options: ReconToolOptions): KVNamespace | undefined {
	return id && options.principalId && SAFE_INVESTIGATION_ID.test(id) ? options.reconJobKv : undefined;
}

/**
 * Remember the deep_infrastructure target beside the owner record (same KV, same TTL, same
 * guards). Retried once; when the write still fails the investigation proceeds, but the report's CT
 * discovery composition will silently have no target, so the start result is told to say so: the
 * returned metadata is empty when nothing is wrong or nothing applies, and carries
 * `ctTargetNotRemembered` when a remembered target was wanted and could not be stored.
 */
async function rememberInvestigationTarget(
	id: string | undefined,
	type: ReconInvestigationType,
	query: string,
	options: ReconToolOptions,
): Promise<Record<string, unknown>> {
	const domain = rememberableDomain(type, query);
	const kv = targetRecordKv(id, options);
	if (!domain || !kv || !id) return {};
	const value: RememberedTarget = { type, domain };
	const stored = await putWithOneRetry(() => kv.put(targetKey(id), JSON.stringify(value), { expirationTtl: OSINT_OWNER_TTL_SECONDS }));
	return stored ? {} : { ctTargetNotRemembered: true };
}

/** The remembered target, or null. Callers run the owner check FIRST — this read is not an authority. */
async function readInvestigationTarget(id: string, options: ReconToolOptions): Promise<RememberedTarget | null> {
	if (!options.reconJobKv || !SAFE_INVESTIGATION_ID.test(id)) return null;
	const raw = await options.reconJobKv.get(targetKey(id)).catch(() => null);
	if (!raw) return null;
	try {
		const parsed = JSON.parse(raw) as Partial<RememberedTarget> | null;
		if (parsed && typeof parsed.domain === 'string' && parsed.type && CT_DISCOVERY_TYPES.has(parsed.type)) {
			return { type: parsed.type, domain: parsed.domain };
		}
	} catch {
		// a garbled entry is a miss, never an error
	}
	return null;
}

/** Hostnames the recon report already lists as `ct_hostname` findings, lower-cased. */
function knownCtHostnames(findings: readonly Record<string, unknown>[]): Set<string> {
	const known = new Set<string>();
	for (const f of findings) {
		if (f.type === 'ct_hostname' && typeof f.title === 'string') known.add(f.title.toLowerCase());
	}
	return known;
}

/**
 * Run `discover_subdomains` for the target and reduce it to a token-cheap summary. Never
 * throws: a failure is `{ unavailable: true }` and the recon report is returned regardless.
 * Every string here reaches `createFinding`, whose chokepoint sanitises metadata recursively.
 */
async function composeCtDiscovery(
	domain: string,
	deps: CtDiscoveryDeps,
	reconFindings: readonly Record<string, unknown>[],
): Promise<Record<string, unknown>> {
	const discover = deps.discover ?? discoverSubdomains;
	const known = knownCtHostnames(reconFindings);
	try {
		const r = await discover(domain, deps.certstream, deps.certstreamAuthToken, {
			signal: AbortSignal.timeout(OSINT_CT_COMPOSE_BUDGET_MS),
			deadlineMs: Date.now() + OSINT_CT_COMPOSE_BUDGET_MS,
			...(deps.certspotterToken ? { certspotterToken: deps.certspotterToken } : {}),
			...(deps.cacheKv ? { cacheKv: deps.cacheKv } : {}),
			...(deps.waitUntil ? { waitUntil: deps.waitUntil } : {}),
		});
		const fresh: string[] = [];
		for (const s of r.subdomains) {
			if (!s.isWildcard && !known.has(s.subdomain.toLowerCase())) fresh.push(s.subdomain);
		}
		return {
			source: 'discover_subdomains',
			basis: 'ct-sample',
			countBasis: r.countBasis ?? 'sample',
			totalSubdomains: r.totalSubdomains,
			concreteSubdomains: r.concreteSubdomains ?? r.totalSubdomains - r.wildcardCerts,
			...(r.cached ? { cached: true } : {}),
			...(r.stale ? { stale: true } : {}),
			...(typeof r.cacheAgeMinutes === 'number' ? { cacheAgeMinutes: r.cacheAgeMinutes } : {}),
			...(r.truncated ? { truncated: true } : {}),
			...(r.sourceUnavailable ? { sourceUnavailable: true } : {}),
			...(r.coverage ? { coverage: formatCoverageLine(r.coverage) } : {}),
			newHostnames: fresh.slice(0, CT_COMPOSE_NEW_NAMES_MAX),
			newHostnamesTotal: fresh.length,
		};
	} catch (err) {
		return { source: 'discover_subdomains', unavailable: true, reason: err instanceof Error ? err.name : 'error' };
	}
}

/**
 * `partial: true` keeps the refusal out of the registry cache (`(r) => !r.partial`): "not owned" is
 * also what a transient owner-record read failure looks like (the check fails closed), so a cached
 * refusal could outlive the KV blip that caused it and deny the real owner for the whole TTL.
 */
function notOwned(id: string): CheckResult {
	return {
		...buildCheckResult(CATEGORY, [
			createFinding(CATEGORY, 'OSINT investigation not available', 'info', `OSINT investigation ${id} is not owned by this principal.`, {
				notOwned: true,
				investigationId: id,
			}),
		]),
		partial: true,
	};
}

/**
 * Store the owner record (the write is retried once). Resolves false when it could not be stored (no
 * KV, no principal, unsafe id, or a put that failed twice): a job nobody can later poll must not be
 * handed out, so the start reports a failure.
 */
async function rememberInvestigationOwner(id: string, options: ReconToolOptions): Promise<boolean> {
	const { reconJobKv: kv, principalId } = options;
	if (!kv || !principalId || !SAFE_INVESTIGATION_ID.test(id)) return false;
	return putWithOneRetry(() => kv.put(ownerKey(id), principalId, { expirationTtl: OSINT_OWNER_TTL_SECONDS }));
}

/**
 * Fail closed: a poll is allowed only when an owner record exists AND equals the caller. A missing
 * record, a KV read error, an absent binding or a missing principal are all "not owned".
 */
async function investigationOwnedByCaller(id: string, options: ReconToolOptions): Promise<boolean> {
	if (!options.reconJobKv || !options.principalId || !SAFE_INVESTIGATION_ID.test(id)) return false;
	const owner = await options.reconJobKv.get(ownerKey(id)).catch(() => null);
	return owner === options.principalId;
}

const buildStartRejection = createRejectedRequestBuilder<'persistenceFailure'>(CATEGORY, 'OSINT investigation start');

/**
 * Trust-boundary validation for the `query` forwarded to bv-recon. Each checker returns a
 * client-safe problem string, or undefined when the query is acceptable for that investigation type.
 * The recon watchlist is the authorisation gate; this is the defence in depth beneath it, so a
 * CRLF/NUL/script/SQL string, a private IP or a metadata host never reaches a recon lookup even if
 * a target is later seeded or the gate regresses.
 */
type QueryChecker = (query: string) => string | undefined;

function domainProblem(query: string): string | undefined {
	const result = validateDomain(query);
	return result.valid ? undefined : (result.error ?? 'invalid domain');
}

/** Dotted-decimal, single-integer or hex IPv4-literal shapes; a colon (IPv6 attempt) is checked separately. */
const IP_LITERAL_SHAPE = /^(?:\d+(?:\.\d+){0,3}|0x[0-9a-f]+(?:\.[0-9a-fx]+){0,3})$/i;
const ORG_NAME_CHARSET = /^[\p{L}\p{N} .,&'-]+$/u;
const HAS_LETTER_OR_DIGIT = /[\p{L}\p{N}]/u;
const USERNAME_CHARSET = /^[A-Za-z0-9._-]{1,64}$/;
const EMAIL_LOCAL_PART = /^(?!\.)(?!.*\.\.)[A-Za-z0-9._%+'-]{1,64}(?<!\.)$/;

function publicIpProblem(query: string): string | undefined {
	return isPublicSmtpAddress(query)
		? undefined
		: 'IP address must be a public IPv4 address (private, loopback, link-local and reserved ranges are not allowed)';
}

function orgNameProblem(query: string): string | undefined {
	if (!ORG_NAME_CHARSET.test(query) || !HAS_LETTER_OR_DIGIT.test(query)) {
		return "organisation name may contain only letters, digits, spaces and . , & ' -";
	}
	return BLOCKED_HOSTS.includes(query.toLowerCase()) ? 'reserved hostname is not allowed' : undefined;
}

/** deep_infrastructure: a valid domain, OR a public IP, OR an organisation name. */
function infrastructureProblem(query: string): string | undefined {
	if (query.includes(':') || IP_LITERAL_SHAPE.test(query)) return publicIpProblem(query);
	// A dotted token without whitespace is a hostname attempt, never an organisation name.
	if (query.includes('.') && !/\s/.test(query)) return domainProblem(query);
	return orgNameProblem(query);
}

function emailProblem(query: string): string | undefined {
	const at = query.indexOf('@');
	if (at < 1 || at !== query.lastIndexOf('@')) return 'must be a valid email address';
	if (!EMAIL_LOCAL_PART.test(query.slice(0, at))) return 'email local part contains invalid characters';
	return domainProblem(query.slice(at + 1));
}

function usernameProblem(query: string): string | undefined {
	return USERNAME_CHARSET.test(query) ? undefined : "username must be 1-64 characters of letters, digits, '.', '_' or '-'";
}

const QUERY_CHECKERS: Record<ReconInvestigationType, QueryChecker> = {
	domain: domainProblem,
	supply_chain: domainProblem,
	deep_infrastructure: infrastructureProblem,
	email: emailProblem,
	username: usernameProblem,
};

/** "Invalid query:" is a client-visible error prefix (see the error allowlist); thrown before any binding call. */
function assertValidQuery(type: ReconInvestigationType, query: string): void {
	const problem = query === query.trim() ? QUERY_CHECKERS[type](query) : 'must not have leading or trailing whitespace';
	if (problem) throw new Error(`Invalid query: ${problem}`);
}

/** Store the owner record, or return the rejection that fails the start (a job nobody can poll must not be handed out). */
async function ownerRecordRejection(id: string, type: ReconInvestigationType, options: ReconToolOptions): Promise<CheckResult | undefined> {
	if (await rememberInvestigationOwner(id, options)) return undefined;
	return buildStartRejection(
		'persistenceFailure',
		`OSINT ${type} investigation could not be started: its ownership record could not be stored, so the investigation could not be polled. Retry.`,
	);
}

export async function osintInvestigateStart(
	type: ReconInvestigationType,
	query: string,
	options: ReconToolOptions = {},
): Promise<CheckResult> {
	assertValidQuery(type, query);
	const outcome = await callReconInvestigateStart(
		options.reconBinding,
		options.reconAuthToken,
		type,
		query,
		undefined,
		undefined,
		options.onBindingDegradation,
	);
	if (!outcome.ok)
		return reconUnavailable(
			outcome.reason,
			`OSINT ${type} investigation could not be started`,
			{
				unbound: `OSINT ${type} investigation is not provisioned in this deployment for ${query}.`,
				// A 404 on the START route cannot mean "unknown id" — no id exists yet. It means the
				// recon service does not expose this investigation type (route/contract drift).
				notFound: `The recon service has no ${type} investigation endpoint, so no investigation was started for ${query}.`,
				upstream: `The recon service did not start a ${type} investigation for ${query}. Nothing was read and no investigation exists — retry, or check the operator credential if this persists.`,
			},
			{ type },
		);
	const started = outcome.data;
	const rejection = await ownerRecordRejection(started.investigationId, type, options);
	if (rejection) return rejection;
	const targetMeta = await rememberInvestigationTarget(started.investigationId, type, query, options);
	return buildCheckResult(CATEGORY, [
		createFinding(
			CATEGORY,
			`OSINT ${type} investigation started`,
			'info',
			`Started ${type} investigation for ${query} (id ${started.investigationId}). Poll with osint_investigation_status.`,
			{
				investigationId: started.investigationId,
				type,
				status: started.status ?? 'running',
				pollWith: 'osint_investigation_status',
				...targetMeta,
			},
		),
	]) as CheckResult;
}

export const osintInvestigateDomainStart = (q: string, o?: ReconToolOptions) => osintInvestigateStart('domain', q, o);
export const osintInvestigateInfrastructureStart = (q: string, o?: ReconToolOptions) => osintInvestigateStart('deep_infrastructure', q, o);
export const osintInvestigateSupplyChainStart = (q: string, o?: ReconToolOptions) => osintInvestigateStart('supply_chain', q, o);

/**
 * Lightweight progress/summary fields surfaced by `osint_investigation_status`.
 * Deliberately EXCLUDES the heavy `findings[]` array — that belongs to the
 * report endpoint. Inlining it here blew past the MCP token cap (53 KB+).
 */
const STATUS_META_KEYS = [
	'id',
	'type',
	'query',
	'status',
	'workflowId',
	'progress',
	'totalChecks',
	'completedChecks',
	'foundCount',
	'aiAnalysis',
	'reportR2Key',
	'options',
	'createdAt',
	'updatedAt',
	'completedAt',
] as const;

/** Per-finding fields kept in the report. Drops the multi-KB `rawData` blob (and `evidenceR2Key`). */
const FINDING_KEEP_KEYS = [
	'type',
	'severity',
	'title',
	'details',
	'confidence',
	'platform',
	'platformCategory',
	'url',
	'createdAt',
	// Citation fields: the lookup that was made, what it returned, and when.
	'query',
	'rawAnswer',
	'observedAt',
] as const;

/** Hard cap on findings returned in a single report response, to stay under the MCP token cap. */
const REPORT_MAX_FINDINGS = 100;

// These projections handle the TOKEN-CAP concern (allowlisting which upstream
// keys survive + truncating the findings[] array) — NOT injection. F7 string
// neutralization + length clamp + depth-bounded recursion of every surviving
// upstream string now happens at the `createFinding` chokepoint
// (`@blackveil/dns-checks/scoring`), so the former per-value `sanitizeUpstreamValue`
// wrapping here was removed as redundant. The key allowlisting below MUST stay.

function projectStatusMeta(s: Record<string, unknown>): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	for (const k of STATUS_META_KEYS) if (k in s) out[k] = s[k];
	return out;
}

/** A quoted answer is evidence, not a payload: long enough to check, short enough for the token cap. */
const RAW_ANSWER_MAX_CHARS = 512;

function clampRawAnswer(value: unknown): unknown {
	return typeof value === 'string' && value.length > RAW_ANSWER_MAX_CHARS
		? `${value.slice(0, RAW_ANSWER_MAX_CHARS)}…`
		: value;
}

function shapeFinding(f: unknown): Record<string, unknown> {
	const src = (f && typeof f === 'object' ? f : {}) as Record<string, unknown>;
	const out: Record<string, unknown> = {};
	for (const k of FINDING_KEEP_KEYS) if (k in src) out[k] = src[k];
	if ('rawAnswer' in out) out.rawAnswer = clampRawAnswer(out.rawAnswer);
	return out;
}

function projectReportMeta(r: Record<string, unknown>): Record<string, unknown> {
	const out: Record<string, unknown> = {};
	// Upstream summary TEXT lives under `investigationSummary`; the bare `summary`
	// key is reserved as the codebase-wide "summary finding" boolean sentinel.
	if ('summary' in r) out.investigationSummary = r.summary;
	if ('total' in r) out.total = r.total;
	const raw = Array.isArray(r.findings) ? r.findings : [];
	out.findings = raw.slice(0, REPORT_MAX_FINDINGS).map(shapeFinding);
	if (raw.length > REPORT_MAX_FINDINGS) {
		out.findingsTruncated = true;
		out.findingsTotal = raw.length;
	}
	return out;
}

function shortText(s: string, max: number): string {
	return s.length > max ? s.slice(0, max) : s;
}

export async function osintInvestigationStatus(id: string, options: ReconToolOptions = {}): Promise<CheckResult> {
	if (!(await investigationOwnedByCaller(id, options))) return notOwned(id);
	const outcome = await callReconInvestigationStatus(
		options.reconBinding,
		options.reconAuthToken,
		id,
		undefined,
		options.onBindingDegradation,
	);
	if (!outcome.ok)
		return reconUnavailable(
			outcome.reason,
			'OSINT investigation status could not be retrieved',
			{
				unbound: `OSINT investigation status is not provisioned in this deployment (investigation ${id}).`,
				notFound: `The recon service has no investigation ${id} — the id is unknown or expired, or it was started moments ago and is not registered yet. Nothing was read; re-poll if you have just started it.`,
				upstream: `The recon service did not return a usable status for investigation ${id}. This is not a statement about the investigation's findings — nothing was read.`,
			},
			{ investigationId: id },
		);
	const s = outcome.data;
	const status = typeof s.status === 'string' ? s.status : 'unknown';
	const parts = [`status=${status}`];
	if (typeof s.completedChecks === 'number' && typeof s.totalChecks === 'number')
		parts.push(`${s.completedChecks}/${s.totalChecks} checks`);
	if (typeof s.foundCount === 'number') parts.push(`${s.foundCount} found`);
	if (typeof s.summary === 'string' && s.summary.trim()) parts.push(s.summary.trim());
	return buildCheckResult(CATEGORY, [
		createFinding(CATEGORY, `Investigation ${id}`, 'info', shortText(parts.join(' · '), 800), {
			...projectStatusMeta(s),
			...(typeof s.summary === 'string' ? { investigationSummary: s.summary } : {}),
			summary: true,
			investigationId: id,
		}),
	]) as CheckResult;
}

export async function osintInvestigationReport(id: string, options: ReconToolOptions = {}): Promise<CheckResult> {
	if (!(await investigationOwnedByCaller(id, options))) return notOwned(id);
	const outcome = await callReconInvestigationReport(
		options.reconBinding,
		options.reconAuthToken,
		id,
		undefined,
		options.onBindingDegradation,
	);
	if (!outcome.ok)
		return reconUnavailable(
			outcome.reason,
			'OSINT investigation report could not be retrieved',
			{
				unbound: `OSINT investigation reports are not provisioned in this deployment (investigation ${id}).`,
				notFound: `The recon service has no report for investigation ${id} — the id is unknown or expired, or no report has been produced yet. Poll osint_investigation_status. No findings were read.`,
				upstream: `The recon service did not return a usable report for investigation ${id}. The investigation may still be running — poll osint_investigation_status and retry. No findings were read.`,
			},
			{ investigationId: id },
		);
	const r = outcome.data;
	const total = typeof r.total === 'number' ? r.total : Array.isArray(r.findings) ? r.findings.length : 0;
	const summary = typeof r.summary === 'string' ? r.summary.trim() : '';
	const meta = projectReportMeta(r);
	// Owner check passed above; the remembered target is read only after it.
	const target = await readInvestigationTarget(id, options);
	const ctDiscovery =
		target && options.ctDiscovery
			? await composeCtDiscovery(target.domain, options.ctDiscovery, meta.findings as Record<string, unknown>[])
			: undefined;
	const ctLine = ctDiscoveryLine(ctDiscovery);
	return buildCheckResult(CATEGORY, [
		createFinding(
			CATEGORY,
			`Investigation ${id} report`,
			'info',
			shortText(`${total} findings.${summary ? ` ${summary}` : ''}${ctLine}`, 1200),
			{
				...meta,
				...(ctDiscovery ? { ctDiscovery } : {}),
				summary: true,
				investigationId: id,
			},
		),
	]) as CheckResult;
}

/** One sentence for the human-readable detail; the structured summary carries the rest. */
function ctDiscoveryLine(ct: Record<string, unknown> | undefined): string {
	if (!ct) return '';
	if (ct.unavailable) return ' CT discovery (discover_subdomains) was unavailable on this call.';
	// Words, not a ">=" sign: the output sanitiser replaces markdown/HTML characters
	// (including ">") with a space, which turned ">=2" into "=2" in 3.100.0.
	const floor = ct.countBasis === 'floor' ? 'at least ' : '';
	return ` CT discovery (discover_subdomains): ${floor}${String(ct.totalSubdomains)} name(s), ${String(ct.newHostnamesTotal)} not in the recon sample.`;
}
