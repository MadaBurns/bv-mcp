<div align="center">

# BLACK**V**EIL DNS

**Know where you stand.**

Source-available DNS & email security scanner for Claude, Cursor, VS Code, and MCP clients across Streamable HTTP, stdio, and legacy HTTP+SSE.

[![GitHub stars](https://img.shields.io/github/stars/MadaBurns/bv-mcp?style=flat&logo=github)](https://github.com/MadaBurns/bv-mcp/stargazers)
[![MCP tools](https://img.shields.io/badge/MCP%20tools-84-brightgreen)](https://github.com/MadaBurns/bv-mcp/actions)
[![BUSL-1.1 License](https://img.shields.io/badge/License-BUSL--1.1-blue.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-2025--06--18-blue)](https://modelcontextprotocol.io/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare%20Workers-F38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/)
[![TypeScript](https://img.shields.io/badge/TypeScript-6.0-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Support on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20us-FF5E5B?logo=ko-fi&logoColor=white)](https://ko-fi.com/madaburns)
[![MCP Queen operational grade](https://mcpqueen.com/badge/com.blackveilsecurity/dns.svg)](https://mcpqueen.com/s/com.blackveilsecurity/dns)

![DNS Security](https://dns-mcp.blackveilsecurity.com/badge/blackveilsecurity.com)

</div>

---

## Try it in 30 seconds

**Claude Desktop** (one-click install):

Download the [Blackveil DNS extension](https://github.com/MadaBurns/bv-claude-dns/releases/latest/download/bv-claude-dns.mcpb) and open it — the current 84-tool surface is available instantly. [Verify your download](https://blackveilsecurity.com/extensions/claude-dns#install).

**Claude Code** (one command):

```bash
claude mcp add --transport http blackveil-dns https://dns-mcp.blackveilsecurity.com/mcp
```

Then ask: `scan anthropic.com`

**Smithery** (one command):

```bash
smithery mcp add MadaBurns/bv-mcp
```

**Verify the endpoint is live:**

```bash
curl https://dns-mcp.blackveilsecurity.com/health
```

No install. No API key. One URL for hosted HTTP:

```
Endpoint   https://dns-mcp.blackveilsecurity.com/mcp
Transport  Streamable HTTP · JSON-RPC 2.0
Auth       None required
```

Transport support:

- `Streamable HTTP`: `POST /mcp`, `GET /mcp`, `DELETE /mcp`
- `Native stdio`: `blackveil-dns-mcp` CLI from the `blackveil-dns` npm package
- `Legacy HTTP+SSE`: `GET /mcp/sse` bootstrap stream plus `POST /mcp/messages?sessionId=...`

For Streamable HTTP, clients should retain the `Mcp-Session-Id` returned by `initialize` and send it on every subsequent request, including notifications. Send the negotiated version in `MCP-Protocol-Version`; unsupported values are rejected with HTTP `400`, while expired or terminated sessions return `404` and require a fresh `initialize`.

---

## What you get

- **84 MCP tools with 19 scoring categories** — SPF, DMARC, DKIM, DNSSEC, SSL/TLS, MTA-STS, NS, CAA, MX, BIMI, TLS-RPT, subdomain takeover, HTTP security headers, DANE, SVCB/HTTPS, DANE-HTTPS, subdomailing, reverse DNS (PTR/FCrDNS), and DNSKEY strength
- **Maturity staging** — Stage 0-4 classification (Unprotected to Hardened) with score-based capping to prevent inflated labels
- **Trust surface analysis** — detects shared SaaS senders in SPF, both cataloged platforms (Google, M365, SendGrid) and uncataloged hosts identifiable by their `spf` delegation label, then cross-references DMARC enforcement to determine real exposure
- **Guided remediation** — `generate` (artifact=`fix_plan`) produces provider-aware prioritized actions; its record artifacts (`spf_record`, `dmarc_record`, `dkim_config`, `mta_sts_policy`, `rollout_plan`) output ready-to-publish records; `validate_fix` confirms whether a fix was applied successfully
- **Supply chain mapping** — `map_supply_chain` correlates DNS signals to build a full third-party dependency graph with trust levels and risk signals
- **Attack path simulation** — `simulate_attack_paths` enumerates specific paths (spoofing, takeover, hijack) with severity, steps, and mitigations
- **Compliance mapping** — `map_compliance` maps scan findings to NIST 800-177, PCI DSS 4.0, SOC 2, and CIS Controls
- **Self-tuning scoring** — adaptive weights adjust category importance based on patterns seen across scans via Durable Object telemetry
- **Per-tier analytics** — usage tracking by auth tier with operator API for tier summaries, key-level usage, and daily digests
- **Read-only** — checks never modify a target and need no authorization from it. Most are passive lookups over public Cloudflare DNS-over-HTTPS; `check_authoritative_dns_infra` and `check_root_server_set` query authoritative and root nameservers directly over TCP/53, and for authenticated callers `check_authoritative_dns_infra` also tests whether a domain's nameservers refuse a zone transfer (no zone data is retrieved)

---

## Tools

```
  84 MCP tools · 7 prompts · 6 resources

  Email Auth             Infrastructure          Brand & Threats       Meta
 ─────────────          ──────────────          ───────────────       ───────────────
  check_mx              check_dnssec            check_bimi            scan_domain
  check_spf             check_ssl               check_tlsrpt          batch_scan
  check_dmarc           check_ns                check_lookalikes      compare_domains
  check_dkim            check_caa               check_shadow_domains  compare_baseline
  check_mta_sts         check_http_security                           explain_finding
  check_subdomailing    check_dane
  check_mx_reputation   check_dane_https        DNS Hygiene           Remediation
                        check_svcb_https       ─────────────         ───────────────
                        check_ptr               check_txt_hygiene     generate (one tool;
  Intelligence          check_srv                                       artifact=fix_plan,
 ─────────────          check_zone_hygiene                              spf_record,
  get_benchmark         check_resolver_         Discovery               dmarc_record,
  get_domain_rank         consistency          ─────────────           dkim_config,
  get_provider_                                 discover_brand_         mta_sts_policy,
    insights            check_rbl               domains                rollout_plan)
  assess_spoofability   cymru_asn               brand_audit_single    validate_fix
  map_supply_chain      rdap_lookup             brand_audit_batch_
  analyze_drift         check_nsec_               start
  resolve_spf_chain       walkability           brand_audit_status
  discover_subdomains   check_dnssec_chain      brand_audit_get_
  map_compliance                                  report
  prioritize_portfolio_
    leads
  simulate_attack_paths check_fast_flux         list_brand_audit_watches
  check_agent_discovery check_dnskey_strength
  check_llms_txt        check_authoritative_dns_infra
                        check_root_server_set   register_brand_audit_watch
                                                delete_brand_audit_watch

  + check_subdomain_takeover (standalone tool + internal — runs inside scan_domain)
  + check_authoritative_dns_infra and check_root_server_set (authoritative DNS infrastructure profile)
  + batch_scan_start / batch_scan_status / batch_scan_findings
    (async start → poll → fetch sibling of batch_scan)
  + sge_quickscan (NZ Secure Government Email readiness for one domain)
  + discover_brand_domains_start / discover_brand_domains_status / discover_brand_domains_findings
    (async start → poll → fetch sibling of discover_brand_domains, for clients that time out on the ~24s sync call)

  Operator-deploy only (BV_RECON binding; degrade to unprovisioned on self-hosted BUSL deployments):
  + check_realtime_threat_feed   — curated intel-gateway threat feed lookup
  + scan_buckets_start           — async cloud-bucket discovery scan (start → poll → findings)
  + scan_buckets_status          — poll status of a running bucket scan
  + scan_buckets_findings        — retrieve findings for a completed bucket scan
  + osint_investigate_domain_start          — async domain OSINT investigation (start → poll → report)
  + osint_investigate_infrastructure_start  — async deep-infrastructure OSINT (domain, IP, or org)
  + osint_investigate_supply_chain_start    — async supply-chain OSINT investigation
  + osint_investigate_username_start        — async username OSINT (owner/enterprise tier only)
  + osint_investigate_email_start           — async email OSINT (owner/enterprise tier only)
  + osint_investigation_status   — poll status of any running OSINT investigation
  + osint_investigation_report   — retrieve report for a completed OSINT investigation

  Internal-only compatibility surface (withdrawn from public `tools/list`; the three active Microsoft 365 / Entra tools proxy through `BV_WEB` and degrade to unprovisioned without it):
  + query_signins                — query Microsoft Entra sign-in logs for a tenant
  + query_ual                    — DEPRECATED tombstone; valid, authorized calls return query_ual_deprecated with no tenant-data access
  + get_ca_policies              — retrieve Conditional Access policies for an Entra tenant
  + assess_coverage              — assess Conditional Access coverage gaps for an Entra tenant
  + map_registrar_products       — map a domain's gaps to registrar brand-protection products
```

### Optional lightweight discovery

For single-domain work, use `/mcp?tool_profile=core` as the Streamable HTTP URL path.
Keep the query parameter on every request, including initialization and `tools/list`.
The core profile lists the following tools:

- Check access with `get_access_context`.
- Audit a domain with `scan_domain` or check compliance with `compare_baseline`.
- Inspect one control with `check_mx`, `check_spf`, `check_dkim`, `check_dmarc`, `check_dnssec` or `check_ssl`.
- Interpret findings with `explain_finding`, draft changes with `generate` and verify them with `validate_fix`.

Use the default `/mcp` for the complete public catalog, including batch jobs and specialist checks.
Only the exact value `core` selects the smaller list. Reconnect after changing URLs if your client caches tools.
This preference changes discovery and initialization guidance only. Tool calls still use the same schemas,
permissions and quotas, including calls by name to tools outside the smaller list.

### Tool discovery metadata (`_meta`)

By default, `tools/list` returns every public tool with server-specific discovery metadata under each tool's `_meta` (the MCP-sanctioned extension point), so a client can group or filter the surface without hard-coding tool names:

- `group` — functional group (`email_auth`, `infrastructure`, `brand_threats`, `dns_hygiene`, `intelligence`, `remediation`, `discovery`, `identity_secops`, `meta`).
- `tier` — scoring tier (`core` / `protective` / `hardening`); absent for non-scoring tools.
- `scanIncluded` — `true` when the tool runs inside `scan_domain`'s parallel audit.
- `recommended` — present (`true`) only on the curated **starter set** (`scan_domain`, `explain_finding`, `compare_baseline`); omitted otherwise. A client facing the full surface can lead with `tools.filter(t => t._meta.recommended)` to avoid overwhelming an LLM with all tools flat. Every tool is still listed — this is an additive signal, not a filter.
- `paidOnly` — present (`true`) only on tools that need a paid tier; omitted otherwise. Derived from the same set the paid-tier gate uses, so a free-tier client can tell before calling which tools will refuse it. Every tool is still listed.

### Authoritative DNS infrastructure

`check_authoritative_dns_infra` measures authoritative DNS infrastructure posture for a hostname over direct DNS-over-TCP/53 from a single vantage, via the `BV_INFRA_PROBE` service binding: TCP/53 reachability, the authoritative AA flag, recursion exposure, SOA serial consistency across nameservers, DNSKEY/RRSIG presence (not validation), IPv4/IPv6 answer parity, and unsupported-query handling. For authenticated callers only, it also runs a zone-transfer refusal test (first response only — no zone data is ever retrieved) and CHAOS `version.bind`/`id.server` disclosure. It does not measure, and reports as inconclusive: UDP/53 reachability, amplification, EDNS large-response/truncation, DNS cookies/RRL, BGP origin, RPKI, route-leak signals, anycast diversity, vantage latency, and RIR/RDAP.

`check_root_server_set` queries a rotating sample of 3 root servers per call and compares the priming NS set, glue, SOA serials, and cross-root consistency with the embedded official root hints, via `BV_INFRA_PROBE`.

Self-hosted or local deployments without `BV_INFRA_PROBE` still return structured partial results. The worker-only mode records the embedded root hints and marks every live-probe capability inconclusive rather than pretending it ran; both tools then withhold their verdict (`checkStatus: 'error'`, excluded from scoring) instead of grading reference data.

---

## Quality & Reliability

The server classifies detected MCP clients by their default response format:

- **Interactive clients**: `claude_mobile`, `claude_code`, `cursor`, `vscode`, `claude_desktop`, `claude_connector`, `windsurf` (auto-format: `compact`)
- **Non-interactive clients**: `mcp_remote`, `blackveil_dns_action`, `bv_claude_dns_proxy`, `unknown` (auto-format: `full`)

The `bv_load_test` class identifies internal load/chaos/tranco-scan traffic so it stays out of real-client analytics segments.

The comprehensive chaos suite validates session stability, authentication precedence, format negotiation, and transport-specific edge cases across Streamable HTTP and Legacy SSE for its supported client fixtures. Without an API key it exercises the public/free-tier path; with a valid key exported as `BV_API_KEY`, it covers Bearer authentication, legacy self-host `?api_key=` compatibility, authenticated SSE bootstrap, and authenticated batch behavior.

Run the client/session chaos suite locally: `python3 scripts/chaos/chaos-test-clients.py`.

Run repeat force-refresh scans to detect production scoring drift:

```bash
BV_API_KEY=... python3 scripts/chaos/score-stability-test.py --count 20 --rounds 3 --concurrency 5
```

The stability harness negotiates MCP protocol `2025-06-18`, accepts JSON and Streamable HTTP SSE responses, and exits non-zero on any transport/tool error or score/category drift. Use `--from <json-file>` with a JSON array of domains for a targeted provider-diversity sweep.

SSOT guardrails are enforced by focused audit tests:

- Tool counts and public resource copy are **generated** from the `TOOLS` registry, not hand-written — `npm run generate:tool-surface` rewrites every advertised count, and `npm run check:tool-surface` fails CI if any drifts. Counts advertised to clients use the **public** surface (`TOOLS` minus internal-only tools), so the number in the docs, the badge, the VS Code listing and the `resources/read` copy is the number `tools/list` actually returns.
- Domain-required validation is derived from each tool input schema.
- Scan timeout budgets are resolved from shared runtime config.
- WASM tool permissions are generated from MCP tool annotations.
- Public quota copy is checked against runtime quota config.

### Version stamps in scan output

Every `scan_domain` / `batch_scan` result carries three reproducibility stamps. They are **three different namespaces** — do not compare them to each other, and do not read any of them as the npm package version unless it says so:

| Field | What it tracks | How often it moves |
| --- | --- | --- |
| `scoringModelVersion` | The scoring **policy**: category weights, profile weights, grade thresholds, severity penalties, the `passed`/missing-control rule, profile detection. | Only when a change alters scores or grades. Slowly — most releases do not touch it. |
| `dnsChecksPackageVersion` | The `@blackveil/dns-checks` **engine package** version bundled by the running build. | Every package release — code, new detections, bug fixes. |
| `scoringConfigHash` | Fingerprint of the **effective scoring configuration** that produced this result, including any `SCORING_CONFIG` override. | Whenever the effective config differs. |

`scoringModelVersion` is **independent of** `dnsChecksPackageVersion` and is normally **lower** — for example model `1.10.0` alongside package `1.18.0`. That is not a version gap, and it does not mean a consumer's vendored copy scores differently from the hosted service: the package advanced eight minors without changing scoring policy. Reading the model version as the package version has twice triggered a false "engine version gap" investigation, which is why both are now emitted side by side.

**When you publish or cite a score, record `scoringConfigHash`** — not either version number. It is the value that identifies the exact scoring configuration behind a result, so two scans carrying the same hash were graded under the same rules.

### Status badge

`GET /badge/<domain>` returns an embeddable SVG — the badge at the top of this README is a live scan of our own domain. It needs no authentication and is subject to the same anonymous rate limits and daily caps as a public scan.

The badge shows the **same customer-facing letter** `scan_domain` reports — the NIST-aligned 6-band grade (A+ ≥95, A ≥90, B ≥80, C ≥70, D ≥60, F <60) — so a domain cannot show one grade on its badge and a different one in its report. Two further states are stated rather than papered over:

- **`<grade> partial`** — the scan was graded, but did not complete every check (a WAF challenge, a timeout, an unreachable host). The hover/aria title gives the exact coverage, e.g. `17 of 19 checks measured`. The grade and its colour are unchanged: coverage and posture are different axes.
- **`unknown`** — the domain could not be measured at all. The badge says so instead of substituting a letter, which would publish a failing grade nobody measured.

See [**docs/scoring.md**](docs/scoring.md) for the grade scales and the evidence rules behind them.

---

## Architecture

```
  MCP Client
      │
      │  POST /mcp (JSON-RPC 2.0)
      │
  ┌───▼──────────────────────┐
  │  Cloudflare Worker       │
  │                          │
  │  Hono ─► Origin check    │
  │       ─► Auth            │
  │       ─► Rate limiting   │
  │       ─► Session mgmt    │
  └───┬──────────────────────┘
      │
  ┌───▼──────────────────────┐
  │  Tool Handlers           │
  │  19 scoring categories   │
  └───┬──────────────────────┘
      │
  ┌───▼──────────────────────┐
  │  Generic Scoring Engine  │
  │  Two-tier model          │
  └───┬──────────────────────┘
      │
  ┌───▼──────────────────────┐
  │  Cloudflare DoH          │
  │  DNS-over-HTTPS          │
  └──────────────────────────┘
```

- **Generic Scoring Engine**: Runtime-agnostic, string-keyed two-tier scoring with configurable weights
- **Infra Probe Binding**: Optional `BV_INFRA_PROBE` service binding supplies live DNS-over-TCP/53 authoritative DNS and root-server evidence for the authoritative DNS infrastructure profile
- **CT Index Binding**: Optional `BV_CERTSTREAM` service binding supplies Certificate Transparency names for `discover_subdomains` and SAN correlation. Operator deployments point it at the owned `bv-ct-index` sidecar (`packages/bv-ct-index`), a forward-only names index built from the public CT logs; source order stays binding, then crt.sh, then CertSpotter, then the last-known-good cache, so the direct sources remain the fallback. See [`docs/bv-ct-index-runbook.md`](docs/bv-ct-index-runbook.md)
- **WASM Policy Engine**: High-performance permission and token checks via `bv-wasm-core`
- **Reliable Sessions**: Hardened tombstone logic prevents race-condition revival of terminated sessions
- **Protocol Enforcement**: Unsupported MCP versions fail closed; notifications and SSE connections use the same session-validity rules as other post-initialize requests
- **Bounded Egress**: Public CT and target-HTML responses are streamed under byte ceilings before parsing or fingerprinting
- **Cryptographic Identifiers**: Session and brand-report identifiers use Web Crypto randomness
- **Adaptive Scoring**: Durable Object telemetry adjusts weights based on real-world distributions
- **Client Awareness**: Automatic response formatting (`compact` vs `full`) based on client `User-Agent`

### Brand-discovery modes (`discover_brand_domains` / `brand_audit_*`)

The `discovery_mode` argument accepts two values:

- **`classic`** (the default everywhere this repo runs out-of-the-box) — the public, BUSL-licensed signal-sweep pipeline. Uses only public-internet data sources (DNS, RDAP, CT logs, MX/TXT inspection). This is the only mode supported for self-hosted deployments and the only mode the open test suite covers end-to-end.
- **`tiered`** — layers a portfolio-aware Tier 0 / infrastructure-graph Tier 1 / declared-evidence Tier 2 pipeline in front of the classic sweep. Tiered mode requires private BlackVeil-internal cross-Worker bindings (`BV_INFRA_GRAPH`, `BV_INTEL_GATEWAY`, `BV_ENTERPRISE`) that are **not packaged with the open distribution** — they live in BlackVeil's production deploy overlay (`.dev/wrangler.deploy.jsonc`) and call into proprietary Workers. Self-hosters cannot enable tiered mode without those bindings.

BlackVeil's hosted production at `dns-mcp.blackveilsecurity.com` flips its runtime default to `tiered` via the env var `BRAND_AUDIT_DISCOVERY_MODE_DEFAULT="tiered"` in the private overlay; the public schema default in `src/schemas/tool-args.ts` stays `'classic'` permanently so anyone building from `main` gets the BUSL-licensed behaviour unchanged. An explicit caller-supplied `discovery_mode` always wins over the env default.

---

## Client setup

The free tier requires no authentication. Authenticated requests bypass per-IP rate limits and follow your tier's daily quota. Hosted production supports:

- **Header**: `Authorization: Bearer <KEY>`
- **Header (alternative)**: `X-API-Key: <KEY>` — for clients that cannot set `Authorization`. If both are sent, `Authorization: Bearer` wins.
- **OAuth 2.1**: optional authorization-code flow with PKCE, enabled only when operators set `ENABLE_OAUTH=true`; owner-key consent is separately gated by `ENABLE_OWNER_OAUTH=true`.
- **Enterprise Managed Auth**: when OAuth is enabled, Claude Team and Enterprise organizations can connect through their identity provider with no per-user sign-in, using the RFC 7523 `jwt-bearer` grant (an ID-JAG assertion) and Claude's client-ID-metadata-document (CIMD) identity. Each customer issuer is an explicit allowlisted tenant; tokens never carry the `owner` tier. Admin setup: [**docs/enterprise-managed-auth.md**](docs/enterprise-managed-auth.md). The silent exchange starts from the HTTP 401 challenge described under paid-only tools below.

The `?api_key=<KEY>` fallback is legacy/self-host compatibility only. BlackVeil hosted production sets `REJECT_QUERY_API_KEY=true`; clients that cannot send headers should use OAuth or an `mcp-remote` header bridge.

For full hosted setup examples, stdio usage, OAuth setup, and legacy fallback endpoints, see [**docs/client-setup.md**](docs/client-setup.md).

To build the service into a product or a scheduled pipeline (storing scores, partial scans, batch jobs, retries, authority to scan), see the [**integrator guide**](docs/integrator-guide.md).

---

## CLI

This repository's root package ships a `blackveil` bin (`src/cli.ts`, built to `dist/cli.js`): a client for the hosted endpoint, not a local scanner. It calls `https://dns-mcp.blackveilsecurity.com/mcp` and works without a key; set `BLACKVEIL_API_KEY` to use a keyed tier's quota (keys are never accepted on the command line). `BLACKVEIL_MCP_URL` overrides the endpoint (HTTPS required except loopback).

```bash
blackveil scan example.com --format json
blackveil check spf example.com
blackveil batch --file domains.txt --fail-below 70
blackveil policy example.com --policy policy.json
blackveil drift save example.com --out baseline.json
blackveil drift compare example.com --baseline baseline.json
blackveil evidence verify baseline.json
```

Commands: `scan`, `check`, `batch`, `policy`, `drift save|compare`, `evidence verify`. Output formats (`--format`): `human` (default), `json`, `ndjson`, `evidence`; `--out <file>` writes to a file, `--fail-below <0-100>` or `--policy <file>` turns a scan into a pass/fail gate. Exit codes: `0` pass, `1` verified policy or integrity failure, `2` usage/input, `3` auth/quota/transport/tool error, `4` ungraded/inconclusive. `blackveil --help` prints the full usage (source of truth: `src/cli/command.ts`).

The npm package `blackveil-dns` is published from release tags by a manually dispatched workflow, and not every release is published, so npm can be behind this repository: `npm view blackveil-dns version` shows what is there. Versions from 3.100.1 carry both the `blackveil` CLI and the `blackveil-dns-mcp` stdio bin; 2.13.0 carries only `blackveil-dns-mcp`. Build from source (`npm ci && npm run build`) for the CLI at the current commit, or use [blackveil-dns-action](https://github.com/MadaBurns/blackveil-dns-action) in CI; it calls the hosted endpoint and needs no npm package.

---

## REST / HTTP

The hosted engine is also reachable without MCP framing through BlackVeil's public API (pointer only; the API's own docs are authoritative):

- **Keyless single checks**: `POST https://www.blackveilsecurity.com/api/v1/tools/lookup` — OpenAPI spec at [`https://www.blackveilsecurity.com/openapi.json`](https://www.blackveilsecurity.com/openapi.json).
- **Keyed, metered full scan**: `POST https://www.blackveilsecurity.com/api/scan/v1/scan` with a tenant API key, on plans that include API access (see [Pricing](#pricing)).

---

## Operator configuration

These settings apply to operators running their own deployment. They are optional — self-hosted (BUSL) deployments fall back to privacy-preserving defaults when they are unset.

### Detailed analytics capture

The public `/mcp` path writes a per-event access log enriched with geolocation and network identity. The write path, PII depth, and retention are operator-controlled:

| Binding / var             | Type  | Purpose                                                                                                                                                                                              |
| ------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MCP_ANALYTICS_QUEUE`     | Queue | **Operator-deploy only.** Batches access-log writes off the request path. Absent on self-hosts → inline-insert fallback (no reverse-DNS lookup).                                                      |
| `ANALYTICS_PII_LEVEL`     | var   | `coarse` (default) \| `standard` \| `full`. Controls access-log PII depth: `coarse` = country/region/ASN + hashed/masked IP; `standard` adds encrypted IP + city; `full` adds lat/long + reverse-DNS (PTR). |
| `ANALYTICS_RETENTION_DAYS` | var   | Access-log retention window in days (default `90`, clamped `1`–`365`). Rows older than the window are pruned by the scheduled handler.                                                                |
| PTR third-party disclosure | — | At `ANALYTICS_PII_LEVEL=full`, caller-IP PTR lookups resolve through the configured DoH chain, whose final fallback is Google Public DNS — an external disclosure of caller-IP-derived queries that operators should weigh before enabling `full`. Per-subject erasure: `POST /internal/analytics/erase?key_hash=…\|ip_hash=…` (strict internal bearer; self-audited). |

### Internal analytics endpoints

These live under the internal auth gate (`/internal/*`) and are called by bv-web, not the public surface:

| Endpoint                                                   | Source           | Notes                                                                                                                |
| --------------------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------- |
| `GET /internal/analytics/usage?days=&key_hash=`           | D1               | Precise per-customer usage report.                                                                                  |
| `GET /internal/analytics/geo?days=`                       | Analytics Engine | Geographic rollup (country/region/city/ASN) for dashboards.                                                          |
| `GET /internal/analytics/forensics?days=&ip_hash=&key_hash=` | D1            | **STRICT-gated, operator-only.** Returns decrypted client IP + PTR for abuse investigation; every call writes a self-audit row. |

---

## Pricing

|                | **Free**                                 | **Developer**                                              | **Enterprise**                              |
| -------------- | ---------------------------------------- | ---------------------------------------------------------- | ------------------------------------------- |
| **Price**      | $0                                       | $39/mo (provisioned by BlackVeil, not self-serve checkout) | [Contact us](https://blackveilsecurity.com) |
| **Scans/day**  | 25 (anonymous, per IP); 50 with a free key | 500 per tool, 5,000 across all tools                       | 10,000+ per tool, 50,000 across all tools   |
| **Checks/day** | Tool-specific limits                     | Tool-specific limits                                       | Tool-specific limits                        |
| **Rate limit** | 50 req/min                               | None                                                       | None                                        |
| **API access** | No                                       | Yes                                                        | Yes                                         |
| **MCP access** | Yes                                      | Yes                                                        | Yes                                         |

Free-tier daily limits depend on whether you send a key. Anonymous (no key): 25 `scan_domain` scans/day per IP, across at most 12 distinct domains/day. Free key: 50/day per tool. Agent, developer and enterprise keys also have a daily total across all tools combined (2,000, 5,000 and 50,000 calls respectively), on top of their per-tool limits; the first call past the total gets HTTP 429. Free keys do not carry the REST scan API (see [REST / HTTP](#rest--http)); "API access" above means that keyed API. Limits are read from `TIER_DAILY_LIMITS`, `TIER_AGGREGATE_DAILY_LIMITS`, `FREE_TOOL_DAILY_LIMITS` and `FREE_DISTINCT_DOMAIN_DAILY_LIMIT` in `src/lib/config.ts`.

Offensive/recon and multi-domain tools (subdomain discovery, attack-path simulation, lookalike/shadow-domain detection, fast-flux detection, supply-chain mapping, real-time threat feed, bucket/OSINT investigations, `batch_scan`, `compare_domains`, brand audits) require a paid plan (Developer tier or higher). An unauthenticated call gets HTTP 401 with a `WWW-Authenticate` challenge pointing at the OAuth protected-resource metadata (Claude shows its Connect card); a signed-in free or agent-tier caller gets an HTTP 403 upgrade-required response (`-32003`). Self-hosts without OAuth enabled keep the 403 for unauthenticated callers. Unauthenticated callers are additionally capped at 12 distinct domains per day (best-effort, fail-open). The OSINT/bucket status and report pollers stay free; the brand-audit and brand-discovery pollers (`brand_audit_status`, `brand_audit_get_report`, `discover_brand_domains_status`, `discover_brand_domains_findings`) have no unauthenticated allowance and return HTTP 429 without a key.

---

## Example prompts

These demonstrate core functionality — paste any of them into Claude with the Blackveil DNS connector enabled:

| Prompt                                                       | What it does                                             |
| ------------------------------------------------------------ | -------------------------------------------------------- |
| `Scan blackveilsecurity.com and tell me what needs fixing`   | Full security audit — score, grade, prioritized findings |
| `Compare the email security of google.com and microsoft.com` | Side-by-side comparison of two domains' postures         |
| `Generate a DMARC record for example.com with reject policy` | Produces a ready-to-publish DNS record                   |
| `What attack paths exist for example.com?`                   | Enumerates spoofing, takeover, and hijack vectors        |
| `Map example.com's compliance against NIST 800-177`          | Maps findings to compliance framework controls           |

---

## Support

- **Bug reports & feature requests:** [GitHub Issues](https://github.com/MadaBurns/bv-mcp/issues)
- **Security vulnerabilities:** [security@blackveilsecurity.com](mailto:security@blackveilsecurity.com) (see [SECURITY.md](SECURITY.md))
- **General questions:** [GitHub Discussions](https://github.com/MadaBurns/bv-mcp/discussions)
- **Support the project:** [Ko-fi](https://ko-fi.com/madaburns) — the hosted scanner is free to use; tips help keep it that way

---

## Responsible use

This tool is intended for **authorized security assessments** of domains you own or have explicit permission to test. Do not use it for unauthorized reconnaissance, harassment, or any activity that violates applicable laws. Findings from attack simulation, spoofability, and subdomain discovery tools should be used to **improve your own security posture**, not to exploit others.

If you discover a vulnerability in a third-party domain, please follow [coordinated disclosure](https://www.cisa.gov/coordinated-vulnerability-disclosure-process) practices.

---

## Self-hosting and license

The supported self-host path is the stdio bin (`blackveil-dns-mcp`) for non-commercial use. The Cloudflare Worker configuration in this repository references BlackVeil-private bindings and is not a third-party deploy target. Under the [LICENSE](LICENSE) Additional Use Grant, providing the Licensed Work as a hosted service to third parties for a fee, or embedding it in a commercial product, is commercial use and needs a separate licence from BLACKVEIL. Commercial licences are available on request via [https://blackveilsecurity.com/contact](https://blackveilsecurity.com/contact).

---

<div align="center">

Built and maintained by [**BLACKVEIL**](https://blackveilsecurity.com) — NZ-owned cybersecurity consultancy.

[Privacy Policy](https://www.blackveilsecurity.com/privacy) · [Terms of Service](https://www.blackveilsecurity.com/terms) · [License](LICENSE) (BUSL-1.1 → MIT on 2030-03-17)

</div>
