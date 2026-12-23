---
name: bv-mcp-security-surface
description: Use when touching bv-mcp's request-security surface — SSRF and safeFetch, the six auth tiers and BV_API_KEY/JWT resolution, rate limits and per-tier daily quotas, paid-only tool gating, the distinct-domain cap, sessions, the /internal/* route capabilities and their bearer keys, OAuth plan→tier mapping, client-visible error wording, MCP protocol-version handling, or fuzzing detection. Symptoms — an unexpected 401/403/404/405/429/503 from /mcp or /internal, a client that connected yesterday and 400s today, a new error string reaching users as a generic fallback, "which key does this internal route want", owner tier silently downgraded to partner, or adding a tool that must be paid-only.
---

# bv-mcp Security Surface

Everything a request passes through before a tool runs. `CLAUDE.md` carries only
the pointer; this is the detail. For *bindings* and their failure semantics see
**bv-mcp-operations**; for who may merge/deploy see **fleet-change-control**.

## SSRF

Blocked IPs/TLDs live in `lib/config.ts`, enforced by `lib/sanitize.ts`. Every
domain input goes through `validateDomain()` + `sanitizeDomain()` **after** Zod.
All outbound fetches use `redirect: 'manual'`.

⚠️ **Attacker-controlled URLs MUST use `safeFetch`** (`lib/safe-fetch.ts`) — BIMI
`l=`/`a=`, redirect targets, anything whose host came from a scanned record. A
fetch to an already-validated hostname may use raw `fetch` with manual redirects.
The distinction is where the hostname came from, not how the URL is spelled.

## Auth: six tiers

`free`, `agent`, `developer`, `enterprise`, `partner`, `owner`.

- Static `BV_API_KEY`, compared constant-time (XOR). Token read from
  `Authorization: Bearer`, then `?api_key=` (a Smithery fallback).
- ⚠️ **Owner tier is IP-gated**: client IP ∉ `OWNER_ALLOW_IPS` → silently
  downgraded to `partner`, *including on the OAuth JWT path*. A custom domain in
  front of the Worker masks the IP, so an owner key can present as partner for
  reasons that have nothing to do with the key. Test against the workers.dev URL.
- JWT tiers are limited to `JwtIssuableTierSchema` (`owner|developer|enterprise`)
  — `partner`/`agent` over JWT → 401.
- The JWT path returns a `keyHash`, so quota and concurrency key on the
  **credential**, not the IP (3.15.1).

**Paid OAuth tiers** (bv-web plan → tier claim → limits), resolved in
`src/oauth/entitlements.ts` via the bv-web binding:

| bv-web plan | tier | scans/day per tool | all tools/day | concurrent |
|---|---|---|---|---|
| free / starter | (none) | 50 | — | 3 |
| pro / business / MCP Developer | `developer` | 500 | 5,000 | 10 |
| enterprise / MCP Enterprise | `enterprise` | 10,000 | 50,000 | 25 |

`agent` (200/day per tool, 2,000/day across all tools, 5) is reachable **only** via bv-web `validate-key`. Static
`BV_API_KEY` → `owner`, subject to the IP gate above.

## Rate limits and quotas

- Unauthenticated: **50/min, 300/hr per IP**; only `tools/call` counts. "Per IP" means per `clientRateKey`
  (`src/lib/client-ip.ts`): one IPv4 address or one IPv6 /64. The limiter functions fold the address themselves;
  allowlists, ownership ids and logs keep the exact address.
- Authenticated bypasses the per-IP limit but pays per-tier daily quotas, two
  counters per key: per tool (`tierToolDailyLimit`), then, only if that allowed,
  the key's total across all tools (`TIER_AGGREGATE_DAILY_LIMITS` on the
  synthetic `__all_tools__` counter; `owner`/`partner`/`free` keys are
  uncapped). Both deny with 429 `-32029`; the total's message ends "across all
  tools" and its `x-quota-*` headers describe the total.
- **Multi-domain scans count per domain** on both counters: `dailyQuotaUnits`
  (`src/mcp/quota-units.ts`) for the tools in `PER_DOMAIN_QUOTA_TOOLS`
  (`batch_scan`, `batch_scan_start`, `compare_domains`,
  `prioritize_portfolio_leads`). The units are counted together or not at all,
  and the total is peeked at first (`tool-daily-peek`), so a refused batch spends
  nothing. A call the tool's schema refuses counts as one. A new tool with a
  `domains` list must join the set or the exemption in
  `test/per-domain-quota.spec.ts`. ⚠️ `/internal/*` calls have no daily counters,
  so bv-web's batches are not metered here.
- **Gate order for `tools/call`** (`executeMcpRequest`, SQ-560): a missing (400)
  or unknown (404) session is rejected before any counter moves. One exception:
  an anonymous call to an auth-required, paid-only or zero-allowance tool skips the session
  check, so it gets its 401/403 (and the OAuth challenge) with or without a
  session; it is never executed. Anonymous
  callers then hit the 50/min + 300/hr limiter, which shares one coordinator
  batch with the per-tool daily count and skips that count when it denies.
  After it come the per-IP and then the global daily caps (that order keeps a client past its own cap from draining
  the shared total), the 401/403 gates,
  force-refresh, distinct-domain, and the concurrency slot last. Authenticated
  callers pass the 403 gates, take the concurrency slot, and only then spend
  per tool and the total; a daily denial gives the slot back, so a call refused
  for concurrency costs no daily quota. Concurrency 429s carry `retry-after` but
  no authenticated `x-quota-*`.
- An id-less `tools/call` is a notification: it never runs and spends no daily
  quota. An anonymous one still uses one minute/hour unit (pinned by
  `test/index.spec.ts`, "tools/call notifications consume exactly one
  rate-limit unit per request").
- Per-tool: `FREE_TOOL_DAILY_LIMITS` (`check_mx_reputation` 5/day + 60-min cache).
- Global cap `GLOBAL_DAILY_TOOL_LIMIT` 500k/day via the `QuotaCoordinator` DO.
- **Distinct-domain cap**: unauthenticated per-IP distinct domains/day
  (`FREE_DISTINCT_DOMAIN_DAILY_LIMIT`, currently 12; KV best-effort, **fail-open**)
  → HTTP **429** + `x-quota-*` headers.

**Paid-only tools**: offensive / recon / multi-domain tools listed in
`GATED_PAID_ONLY_TOOLS` (`lib/config.ts`) are developer+ only —
unauthenticated callers get HTTP **401** with a `WWW-Authenticate` challenge when
OAuth is ready and **403** otherwise. Signed-in free/agent callers receive HTTP
**403** `UPGRADE_REQUIRED` (`-32003`). See `gated-tools-ssot.audit.test.ts`.
OSINT and bucket pollers stay free.

**Explicit zero allowances** on `brand_audit_status`, `brand_audit_get_report`,
`discover_brand_domains_status` and `discover_brand_domains_findings` require an
eligible account. Anonymous calls receive the same 401/403 split. Signed-in
callers with an explicit zero get 403. Keep each tier's own limits and fallbacks.
These refusals emit `gated_tool` and spend no per-tool quota. Temporary volume
limits still return 429.

⚠️ Free-tier paid-gating and the distinct-domain cap are **public-`/mcp` only**.
The internal path bypasses both — bv-web enforces paid entitlement before it
forwards.

## Request envelope

- **Body**: 10 KB on `/mcp`.
- **IP source**: `cf-connecting-ip` **only**. Never `x-forwarded-for` — it is
  client-settable, and reading it is how an attacker picks their own rate-limit
  bucket.
- **Origin**: MCP-compliant rejection of unauthorized browser `Origin`;
  `ALLOWED_ORIGINS` is configurable.

## Sessions

Idle TTL 2h sliding, KV + in-memory dual-write. Missing session → **400**;
expired → **404**. Creation limited to 30/min per IP. IDs are exactly 64
lowercase hex. `DELETE /mcp` accepts the `Mcp-Session-Id` **header only**.
`SESSION_CREATE_BY_IP` is LRU-capped at 5000; `LEGACY_STREAMS` at 500.

## `/internal/*` route capabilities

The route family is guarded by `cf-connecting-ip` **presence**
(`isPublicInternetRequest()`) — a request from the public internet gets **404**,
not 401, so the surface does not advertise itself.

Beyond that guard the capabilities are **distinct keys, not one shared secret**:

| Key | Capability |
|---|---|
| `BV_WEB_INTERNAL_KEY` | general web tools + analytics |
| `BV_MOBILE_INTERNAL_KEY` | scan-only mobile calls |
| `BV_MCP_TENANT_KEY` | tenant orchestration |
| `BV_MCP_TOOL_DELEGATION_KEY` | web Brand Watch register/list/delete |
| `BV_MCP_WATCH_CLEANUP_KEY` | ops-only list/delete |
| `BV_MCP_OAUTH_MINT_KEY` | bv-web-held; gates `/internal/oauth/grants`, `/internal/trial-keys*` and `/internal/oauth/ema-self-serve/*`; one shared value on both Workers |
| `BV_MCP_EMA_ADMIN_KEY` | operator-only; gates `/internal/oauth/ema-tenants*` plus approve/reject; never on bv-web |
| `BV_MCP_OAUTH_REVOKE_KEY` | subject revocation |

- High-trust capabilities require **at least 32 UTF-8 bytes** and **fail closed
  on secret reuse** — two capabilities sharing a value is a startup failure, not
  a warning.
- **Missing** route credential → **503**. **Wrong** credential → **401**.
- ⚠️ The legacy `REQUIRE_INTERNAL_AUTH=false` escape hatch applies **only** to
  general tools/analytics. Tenant delegation/orchestration, OAuth/trial
  administration, and forensics/erasure always enforce their dedicated bearer.
- `X-Tenant` + `X-Auth-Tier` are accepted **only** with one of the two narrow
  tenant capabilities; the fleet web key is rejected for them.
- Mutating calls support durable `Idempotency-Key` replay protection.

## Bound public door (`BoundPublicDoor`)

A third way in, for another Worker on the same account that should use the
public tool surface under **its own API key** over a service binding. The caller
binds with `"entrypoint": "BoundPublicDoor"`. Code: `src/lib/bound-door.ts`, the
class and `handleBoundPublicDoorRequest` in `src/index.ts`; tests
`test/bound-public-door.spec.ts`.

- Serves **`/mcp` only** (exact path). Everything else, `/internal/*` included,
  is **404** before the app sees it. A binding to this name cannot reach the
  default handler.
- Serves **GET, POST and DELETE only**; any other method is **405** with an
  `Allow` header. No browser calls this door, so it answers no CORS preflight
  (the default handler answers `OPTIONS` before auth).
- A bound request is recognised by **object identity** (a module-private
  `WeakSet<Request>` filled only by the entry point), never by a header. Nothing
  a public-internet caller sends can set it.
- **A valid key is mandatory**: no key or a wrong key → **401**. On an ordinary
  call a throttled (429) or unreadable (503) credential keeps that status.
  ⚠️ `get_access_context` differs from the default handler: its key lookup is
  read-only and reports every key it cannot place as "unreadable", so the door
  refuses any caller it cannot authenticate there with **401** (the default
  handler serves a 503 "unavailable" receipt). Consequence: over this door the
  diagnostic works only for keys that resolve read-only (static keys, JWTs).
  Tier, quotas, sessions and paid-only gating are the ordinary public ones.
- **`cf-connecting-ip` from the caller is dropped at the door.** A bound call
  has no edge-set client IP, and a header the calling Worker set itself is only
  its claim. So every bound request is IP `unknown`: there is no IP to put an
  anonymous caller in a rate-limit bucket by, which is why the key is mandatory.
- Access-log rows carry **`source = 'binding'`**. The client-IP audit counts
  `source = 'public'` only, so bound traffic neither trips nor dilutes it.
- ⚠️ With `OWNER_ALLOW_IPS` set, an **owner** key over this door is downgraded
  to `partner`: the gate needs a client IP and there is none
  (`applyOwnerIpGate`, `src/lib/tier-auth.ts`).
- The door has **its own key-resolution rate bucket** (`BOUND_DOOR_RATE_PRINCIPAL`,
  passed to `resolveTier` as `ratePrincipal`; also used for the access-context
  limiter). It is separate from the `unknown` bucket that default-handler
  requests with no `cf-connecting-ip` share, so junk keys sent there cannot
  throttle the door, nor the reverse. ⚠️ All bound callers still share that one
  door bucket with each other.
- ⚠️ A plain binding (no `entrypoint`) still reaches the default handler and is
  logged as `public` with no client IP. Use the named entry point.

## Keyless doors (`TrackerDoor`, `MobileDoor`, `OperatorDoor`)

Named entry points for this account's own callers, usable with **no API key**.
Being able to bind to the name is the grant, so the rights are fixed per door in
one table, `KEYLESS_DOORS` (`src/lib/keyless-door.ts`). All three share
`handleKeylessDoorRequest` in `src/index.ts`; tests `test/keyless-doors.spec.ts`.

| Entry point | Path and methods | Rights | `client_type` in the log |
|---|---|---|---|
| `TrackerDoor` | `/mcp`; GET, POST, DELETE | `developer` tier on its own principal | `tracker` |
| `MobileDoor` | `/internal/tools/call`; POST | the internal `mobile` principal: `scan_domain` only, no batch, no tenant headers | `mobile` |
| `OperatorDoor` | `/mcp`; GET, POST, DELETE | `owner` tier; `OWNER_ALLOW_IPS` does not apply, because there is no client IP | `operator` |

- Any other path is **404** and any other method **405**, before the app runs.
- Recognised by **object identity**, like the bound public door: a module-private
  `WeakMap<Request, KeylessCaller>` filled only by `admitKeylessRequest`. ⚠️ Never
  replace it with a header, query or body check. A public caller could then claim
  owner rights; the spec fails if you do.
- **What the caller sends cannot change its rights.** The door drops
  `cf-connecting-ip`, `Authorization`, `X-API-Key`, `X-BV-Legacy-Owner-Token` and
  `?api_key=`, and never calls `resolveTier`. A new way to present a credential
  or an address must be added to `DROPPED_HEADERS`.
- Each `/mcp` door has its own `keyHash`, so its quotas, concurrency,
  session-creation limits and brand-audit ownership are its own. A session id
  carries no rights and is not tied to the door that opened it: any caller who
  has the id can use or close that session, with that caller's own rights. Items created earlier under an API key
  belong to that key's principal and are not visible through the door.
- `MobileDoor` picks the `mobile` principal before the bearer gate, so
  `REQUIRE_INTERNAL_AUTH=false` does not widen it.
- Access-log rows carry `source = 'binding'` and the caller name in `client_type`.
  As on every door, only calls that name a domain write a row.
- ⚠️ Any Worker on the same Cloudflare account can bind to these names, and so can
  a local process logged in to it. Do not share the account with untrusted code.
- A new caller gets its own row in `KEYLESS_DOORS` and its own class. Do not add
  a caller name parameter to an existing door.

## Enterprise Managed Auth (jwt-bearer / ID-JAG)

`POST /oauth/token` `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` (`handleJwtBearerGrant` → `acceptIdJag`, `src/oauth/token.ts`; the 600/min per-IP ceiling runs before the body read for every grant, then jwt-bearer uses only its (IP, issuer) 120/min bucket and never the 30/min shared bucket). Customer guide `docs/enterprise-managed-auth.md`; seeding `docs/operator-runbook.md` §8a.

- **Tenant allowlist** (`src/oauth/ema-tenants.ts`): ONE QuotaCoordinator Durable Object instance `ema-registry`, keys `ema:tenant:<tenant_id>`, `ema:issuer:<issuer>` → the one approved owner, `ema:floor:<tenant_id>` (epoch/rev high-water mark that survives a delete), `ema:migrated` (one-shot legacy-KV import; every EMA call is 503 until it exists). Every approval/epoch/issuer/reject decision runs inside one storage transaction; payloads are strict and server fields (`token_epoch`, `rev`, timestamps) are never caller-set. Records are plaintext at rest. Operator writes go via `/internal/oauth/ema-tenants*` (incl. approve/reject) under `BV_MCP_EMA_ADMIN_KEY`; customer self-serve goes via `/internal/oauth/ema-self-serve/*` under `BV_MCP_OAUTH_MINT_KEY`. Self-serve PUT body is `{name, issuer, enabled, tier, entitlement_expires_at}` (expiry required, at most now+400d; `tenant_id` must be `web-` prefixed); errors: 400 `issuer_not_allowed`, 400 `issuer_discovery_failed`, 409 `tenant_managed_by_operator`, 503 `ema_store_unavailable`. Approve takes `{issuer, jwks_uri, rev}` (`npm run ema:approve` prints the request) and answers 409 `approval_stale` or `issuer_conflict`. The issuer lookup runs before signature verification: an unregistered `iss` fails closed regardless of how the assertion is signed.
- **Validation order** (first failure is final; static descriptions; `Cache-Control: no-store`): body shape (`invalid_request`) → issuer pinned to Host → header `typ` = `oauth-id-jag+jwt` → enabled, unexpired tenant (`invalid_grant`) → client in `allowed_client_ids` and `resolveClient` (`invalid_client`) → claim `client_id` = request (`invalid_grant`) → signature via `getJwksCached` + `verifyJwsWithJwks`, ONE forced refetch on `no_key` (every JWKS failure is `invalid_grant`) → `aud` = our issuer, exp/iat window (30s skew, lifetime ≤ 1h), `sub`/`jti` → `resource` = `${issuer}/mcp` (`invalid_target`) → one-time `jti`.
- **One-time jti**: `claimAssertionJti(tenant.issuer, jti)` on `QUOTA_COORDINATOR` until exp+30s. A state outage is 503 `temporarily_unavailable`, never an admitted replay.
- **Minted token**: subject `ema:<tenant_id>:<first 32 hex of sha256(sub)>`, tier = the tenant tier (`developer`/`enterprise`, **never `owner`**), TTL = min(1h, tenant entitlement), scope always `mcp`, NO `refresh_token`. Tokens carry `tep` (the tenant's `token_epoch`, bumped by every revoking write: suspend, re-key, tier change, client-id removal, delete floor); `tier-auth.ts` re-reads the registry record for `ema:` subjects only (in parallel with the token-version read) and answers 401 when the tenant is missing, disabled, lapsed, re-tiered or on a newer epoch, so a revoking write cuts off issued tokens immediately (strongly consistent); a registry outage is 503, never 401.
- **CIMD** (`src/oauth/cimd.ts`): fetched client documents are cached at `oauth:cimd:<sha256hex(url)>` (TTL 1h; outside the `oauth:client:` keyspace, so no `cimd:<hex>` client-id alias exists), a failed fetch is negatively cached 60s at `oauth:cimd-neg:<sha256hex(url)>`, cache-miss fetches are limited to 10 per IP per minute on `/oauth/authorize`; JWKS at `oauth:ema-jwks:<sha256hex(uri)>` (TTL 600s, forced refetch throttled to 1/60s).
- **Metadata flags Claude looks for** (`discovery.ts`): `authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:id-jag"]` and `client_id_metadata_document_supported: true` (plus jwt-bearer in `grant_types_supported`). Live check: `npm run check:ema`.

## Client-visible error wording is an ALLOWLIST

`sanitizeErrorMessage()` (`lib/json-rpc.ts`) passes a message through only if it
starts with one of: `'Missing required'`, `'Invalid'`, `'Domain '`,
`'Resource not found'`, `'Rate limit exceeded'`. Anything else becomes a generic
fallback.

⚠️ So **a new client-visible error must start with one of those prefixes** or it
silently disappears into the fallback and the user learns nothing. This is the
usual reason a freshly added, carefully worded error message "doesn't show up".

Rate limiting specifically: HTTP **429** + JSON-RPC `-32029` in the body
(`useErrorEnvelope`), `retry-after` set. **Every** rate-limit/quota path in
`mcp/execute.ts` returns `httpStatus: 429` — asserted by `test/index.spec.ts`.

## Protocol-version handling — two channels, OPPOSITE postures

1. `initialize` params `protocolVersion` — **LENIENT**. Negotiated, never
   rejected.
2. The `MCP-Protocol-Version` **HTTP header** on post-init requests — **STRICT**.
   Unsupported → warn + **HTTP 400**. Absent → accepted. `initialize` exempt.
   (Verified live 2026-08-04.) The error body comes from
   `unsupportedProtocolVersionError` (`src/mcp/dispatch.ts`): it names the value
   received and the supported versions and echoes a single request's id. ⚠️ Keep
   its code at `-32600`: header-negotiating clients fall back to `initialize`
   on exactly that code.

⚠️ **A client that suddenly 400s only after `initialize` has a header problem,
not a bug.** `SUPPORTED_PROTOCOL_VERSIONS` lives in `src/mcp/dispatch.ts`.

Related SSE gate: `GET /mcp` runs `acceptsSSE()` (`src/lib/sse.ts`) **before**
the session check, accepting `text/event-stream` or an RFC 9110 wildcard. A
non-SSE `Accept` → **405** + `Allow: GET, POST` (per MCP 2025-06-18 — **not**
406). Past the gate with no session → **400**. Legacy `GET /mcp/sse` behaves the
same.

## Fuzzing detection

Pattern-based over `unknown_tool`, `unknown_method`, `zod_arg`, `auth_fail`; a
15-min cron raises and resolves a webhook alert. Files: `lib/fuzzing-detector.ts`,
`lib/fuzzing-counter.ts`, `schemas/alerting.ts`, and `handleFuzzingScan` in
`scheduled.ts`. Thresholds are `FUZZ_THRESHOLDS` in `lib/config.ts` and are
audit-enforced.

## Red flags

- "My new error message shows as a generic failure" → it does not start with an
  allowlisted prefix.
- "The owner key behaves like partner" → the IP gate; you are probably going
  through the custom domain rather than workers.dev.
- "The client worked yesterday, now every call after initialize 400s" → the
  strict `MCP-Protocol-Version` header channel.
- "`/internal/...` returns 404 from my machine" → correct; that guard is
  `cf-connecting-ip` presence, and it is meant to look absent.
- "503 on an internal route" → the credential is **missing**, not wrong. 401 is
  wrong-credential.

## Provenance

Split out of `CLAUDE.md` 2026-09-11, verbatim, when that file was trimmed back to
pointers (it had reached 28,897 B / ~7.2k tokens loaded unconditionally in every
session). No content was dropped in the move. Per the fleet rule in
`cc-repo-operations` §7.1: depth belongs in a skill that loads on description
match, CLAUDE.md carries the pointer.
