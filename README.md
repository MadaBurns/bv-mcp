<div align="center">

<img src="https://raw.githubusercontent.com/MadaBurns/bv-mcp/main/assets/bv-logo-mark.png" width="64" height="64" alt="BlackVeil" />

# BlackVeil — DNS and email security

**Could someone send a fake invoice in your name?**

Source-available DNS & email security scanner for Claude, VS Code, Grok Build (formerly Cursor) and other MCP clients. Check what SPF authorises and what DMARC asks receivers to do. See the evidence, plan a change and recheck it from your assistant or the CLI.

[**Try the interactive example**](https://www.blackveilsecurity.com/proof) · [Scan a domain](https://www.blackveilsecurity.com/scanner) · [Connect an assistant](#run-your-first-check)

[![Public MCP tool count](https://img.shields.io/badge/MCP%20tools-83-brightgreen)](#tools)
[![MCP protocol 2025-11-25](https://img.shields.io/badge/MCP-2025--11--25-blue)](#client-setup)
[![BUSL-1.1 License](https://img.shields.io/badge/License-BUSL--1.1-blue.svg)](LICENSE)

[Worked example](#a-dmarc-finding) · [CLI](#cli) · [Prompts](#example-prompts) · [Tools](#tools) · [Scoring](#quality--reliability) · [Pricing](#pricing)

</div>

<a id="try-it-in-30-seconds"></a>

## Run your first check

**Claude web or Desktop** · Open [BlackVeil DNS Security](https://claude.ai/directory/blackveil-dns) and choose **Connect** or **Install** if needed. In a new chat, open **+ → Connectors** and enable BlackVeil. Review any permissions. If the listing is unavailable, [add a custom connector](docs/client-setup.md#claude-desktop) with this URL.

`https://dns-mcp.blackveilsecurity.com/mcp`

**Claude Code** · Check `/mcp` first. If BlackVeil is missing, add the hosted server for the current project.

```bash
claude mcp add --transport http blackveil-dns https://dns-mcp.blackveilsecurity.com/mcp
```

**[Other clients](#client-setup)** · Use Streamable HTTP with the same URL. For a smaller tool list, use the [optional core profile](#optional-core-profile-v31280).

Try this with a domain you own or have permission to assess. Replace `example.com` with that domain.

> Use BlackVeil to scan example.com. What should I fix first? Show the evidence and flag anything you couldn’t check.

Look for a `scan_domain` call and a report with findings or coverage limits. [No tool call?](docs/troubleshooting.md)

A single-domain scan works without a key. [Daily limits](#pricing) apply. Multi-domain comparisons, supplier mapping and brand audits require a paid plan.

**Prefer a terminal?** [Use the CLI](#cli) without configuring an AI client.

## A DMARC finding

Suppose a mail administrator asks why a domain’s DMARC record requests no enforcement. This **synthetic example** uses a [test fixture](test/check-dmarc.spec.ts#L60-L67). The record is abbreviated.

| Evidence | Result |
| --- | --- |
| Published policy | `v=DMARC1; p=none; …` |
| Finding | DMARC policy set to none |
| Severity | High |
| Meaning | The domain requests no specific handling of messages that fail DMARC. Each receiver decides what to deliver. |

1. **Assess.** Run `scan_domain` for context, then `check_dmarc` to inspect the current policy.
2. **Explain.** Ask `explain_finding` what the policy means for unauthenticated mail. A team may choose this policy while it collects reports during rollout.
3. **Plan.** Ask `generate` for a `rollout_plan`. Review reports and confirm legitimate senders pass aligned SPF or DKIM before increasing enforcement.
4. **Verify.** After an administrator publishes the change and DNS caches expire, run `validate_fix` with `check=dmarc`. If the result is `not_assessed`, verification is still pending.

BlackVeil drafts changes. The administrator controls publication. DNS alone cannot authenticate a specific invoice or identify every legitimate sender.

<details>
<summary>Watch the 17-second example with a fictional invoice</summary>

![A fictional invoice uses example.test. The published DMARC record has p=none, so it asks for no enforcement.](https://raw.githubusercontent.com/MadaBurns/bv-mcp/main/assets/dmarc-invoice.gif)

</details>

## Example prompts

Replace `example.com` with a domain you own or have permission to assess.

- **Check impersonation risk.** “Use BlackVeil to check SPF and DMARC for example.com. Which senders does SPF authorise? What does DMARC ask receivers to do if authentication fails? Distinguish published policy from actual delivery.”
- **Prioritise fixes.** “Scan example.com with BlackVeil. Rank up to three issues, show the evidence for each and identify any checks that could not finish.”
- **Verify a change.** “I changed DMARC for example.com. Use BlackVeil to recheck it. Tell me the observed policy, any remaining findings and whether the evidence is conclusive.”

| Ask your client | Access |
| --- | --- |
| Which senders does my SPF record authorize? | Free |
| Explain the highest-severity finding and show the record behind it. | Free |
| Draft a fix plan and tell me how to verify each change. | Free |
| I changed DMARC. Does the new record match my intended policy? | Free |
| Does this domain meet our email security baseline? | Free |
| Map the findings to NIST controls and identify evidence gaps. | Free |
| Compare the email controls on our two domains. | Developer or higher |
| Which suppliers appear in our DNS records, and which can send mail? | Developer or higher |
| Review our brand audit for domains that need investigation. | Developer or higher |

## What you get

**83 MCP tools with 19 scoring categories**. Start with the question you need to answer.

**DNS and infrastructure.** Check DNSSEC, delegation and HTTPS configuration. Use `check_ssl` to distinguish logged certificates from the certificate served by a host.

**Email authentication.** Inspect SPF, DKIM and DMARC together. Trace indirect senders with `resolve_spf_chain`.

**Domain assessment.** Use `scan_domain` for a grade and prioritized findings. Compare a later result with a saved snapshot using `analyze_drift`.

**Remediation.** Turn a finding into a proposed record or a staged rollout with `generate`, then recheck the affected control.

**Brand monitoring.** Review a `brand_audit_single` report before deciding whether to register a recurring watch.

**Supplier review.** Use `map_supply_chain` to identify third parties visible in DNS. Confirm business ownership separately.

**Compliance.** Map observations to controls with `map_compliance`. A mapping supports an evidence review and cannot certify compliance.

**Portfolio review.** Use `batch_scan` to summarize multiple domains or `compare_domains` for a side-by-side comparison.

## Client setup

[Full client setup guide on GitHub](https://github.com/MadaBurns/bv-mcp/blob/main/docs/client-setup.md) · [Troubleshooting on GitHub](https://github.com/MadaBurns/bv-mcp/blob/main/docs/troubleshooting.md)

Use [`blackveil-dns`](https://www.npmjs.com/package/blackveil-dns) to run the local MCP server (`blackveil-dns-mcp`) or the CLI (`blackveil`). npm installs the SDK automatically. The hosted connector requires no npm installation.

Building DNS checks into your own application? Use the [`@blackveil/dns-checks` SDK](https://www.npmjs.com/package/@blackveil/dns-checks) for individual checks, findings and scoring.

**Desktop extension** · Download the [BlackVeil DNS extension](https://github.com/MadaBurns/bv-claude-dns/releases/latest/download/bv-claude-dns.mcpb), compare its SHA-256 checksum with the [release checksums](https://github.com/MadaBurns/bv-claude-dns/releases/latest/download/SHA256SUMS.txt) and open it.

| Client | Connection |
| --- | --- |
| [Claude Desktop](docs/client-setup.md#claude-desktop) · [Claude Mobile](docs/client-setup.md#claude-mobile-ios--android) | Hosted connector, or extension on Desktop |
| [Claude Code](docs/client-setup.md#claude-code) | Native HTTP command above |
| [Codex CLI](docs/client-setup.md#codex-cli) | Streamable HTTP with an optional bearer token environment variable |
| [VS Code and GitHub Copilot](docs/client-setup.md#vs-code--github-copilot) | Copilot Global or editor-managed Local configuration |
| [Grok Build (Cursor)](docs/client-setup.md#cursor) · [Devin Desktop (Windsurf)](docs/client-setup.md#windsurf) | Remote server URL |
| [Local stdio](docs/client-setup.md#transport-options) | `blackveil-dns-mcp` from the `blackveil-dns` npm package |

[Migrating from Smithery?](docs/client-setup.md#smithery)

### Authentication

Use OAuth where supported or send `Authorization: Bearer <KEY>`. Clients that cannot set that header can use `X-API-Key`. Bearer credentials take precedence. BlackVeil hosted production sets `REJECT_QUERY_API_KEY=true`. Keep keys out of URLs.

[Authentication guide](docs/client-setup.md#authentication) · [Enterprise managed auth](docs/enterprise-managed-auth.md) · [Troubleshooting](docs/troubleshooting.md)

<details>
<summary>Transport and session details</summary>

Streamable HTTP uses JSON-RPC 2.0 at `/mcp`. The server negotiates MCP `2025-11-25`, `2025-06-18` or `2025-03-26`. Send the returned `Mcp-Session-Id` and negotiated `MCP-Protocol-Version` on subsequent requests. On HTTP `404` with a session ID, discard it and send `initialize` without the stale header. See [transport options](docs/client-setup.md#transport-options). Legacy HTTP+SSE clients open `GET /mcp/sse` and post to the returned message endpoint.

Check service availability with `curl https://dns-mcp.blackveilsecurity.com/health`. A health response does not verify account access. Use `get_access_context` to inspect the effective tier. A key that is not accepted returns `authenticated: false` with `reason: credential_rejected`. If `available` is false, the tier could not be verified.

</details>

## Pricing

[Current hosted plans](https://www.blackveilsecurity.com/pricing) · Prices in USD. The free allowance covers single-domain work. For protected tools, sign in with a workspace that has MCP access. Creating an account alone does not enable these tools. [Request Developer access](https://www.blackveilsecurity.com/contact?service=mcp-developer) ($39/month, provisioned by BlackVeil) or [discuss Enterprise pricing](https://www.blackveilsecurity.com/contact?service=mcp-enterprise).

Brand audits have a [separate monthly budget](src/lib/brand-audit-quota.ts) of **50 targets on Developer** and **500 on Enterprise**. A scheduled watch keeps the plan it was registered under; see [changing plan](docs/enterprise-managed-auth.md#changing-plan-with-brand-audit-watches).

<details>
<summary>Daily limits by plan</summary>

| Free | Daily allowance |
| --- | --- |
| **Scans/day**  | 25 per IP without a key, 50 per free key |
| **Checks/day** | Tool-specific limits |

- **Developer** — 500 per tool, 5,000 across all tools
- **Enterprise** — 10,000+ per tool, 50,000 across all tools

A multi-domain scan counts once per domain: a `batch_scan` of 10 domains uses 10. The Enterprise default is 10,000 per tool. Individual tools can have higher or lower limits on any plan. BlackVeil does not currently issue free or agent keys on request. Without a key, a best-effort limit of 12 distinct domains per IP per day also applies. For IPv6, one IP means one /64 network.

</details>

<details>
<summary>Quota enforcement and access errors</summary>

Agent, developer and enterprise keys also have a daily total across all tools combined (2,000, 5,000 and 50,000 calls respectively). [Multi-domain scans](docs/client-setup.md#how-multi-domain-scans-count) count once per domain on both limits. See `TIER_AGGREGATE_DAILY_LIMITS` and the [per-tool limits](src/lib/config.ts).

A paid tool can trigger a `401` OAuth challenge on the hosted server. An authenticated caller on an insufficient tier receives `403`. A `429` response indicates a rate or quota limit. Some job reports require the identity that created the job. See the [integrator guide](docs/integrator-guide.md) for retries, storage and ownership.

</details>

## Architecture

The hosted Cloudflare Worker checks access and quotas before dispatching a tool. Each follow-up step below is a separate request.

```mermaid
flowchart TD
    accTitle: From domain evidence to verification
    accDescr: BlackVeil collects evidence and proposes fixes. An administrator reviews and applies changes before the client requests verification.
    A[MCP client] --> B[BlackVeil DNS server]
    B --> C[DNS and security evidence]
    C --> D[Coverage, score and findings]
    D --> E[Proposed remediation]
    E --> F[Administrator reviews and applies changes]
    F --> G[Verify the affected control]
```

## Quality & Reliability

A grade describes externally observable configuration. Review **coverage alongside the grade**. A timeout leaves an evidence gap. If too few checks complete, the scanner withholds the grade. The scoring model weights controls by domain profile. Adaptive telemetry does not change the reported score.

Results can be cached. After publishing a change, allow time for DNS propagation. Where supported, `force_refresh` bypasses the tool cache subject to quota. It cannot expire records held by other resolvers.

### Version stamps in scan output

Record `scoringConfigHash` with a score. It identifies the effective configuration. `scoringModelVersion` tracks scoring policy and `dnsChecksPackageVersion` tracks the engine package. Check both policy and configuration before comparing results across time.

### Status badge

`GET /badge/<domain>` provides an SVG grade. A partial label flags incomplete coverage. An unknown result means no grade is available. [Scoring and evidence rules](docs/scoring.md)

## Tools

  83 MCP tools · 7 prompts · 6 resources

### Optional core profile (v3.128.0+)

For single-domain work, servers running v3.128.0 or later support `/mcp?tool_profile=core` over Streamable HTTP. Keep the query parameter on every request, including initialization and `tools/list`. Reconnect after switching URLs if the client caches tools.

`https://dns-mcp.blackveilsecurity.com/mcp?tool_profile=core`

The core profile lists 12 tools for checking access, scanning a domain, inspecting individual controls and verifying fixes. See the [complete core list](src/mcp/tool-profile.ts). Use the default `/mcp` for the full public catalog, including batch jobs and monitoring.

The profile changes discovery and initialization guidance only. Direct calls to unlisted tools still follow the same schemas, permissions and quotas.

### Tool discovery metadata (`_meta`)

`tools/list` returns the complete public catalog on `/mcp`. To explore the current 83-tool surface, start with the three tools marked `_meta.recommended`.

- `scan_domain` assesses one domain.
- `explain_finding` explains a specific result.
- `compare_baseline` checks a fixed policy.

Clients can group tools by `_meta.group` and use `_meta.scanIncluded` as a guide to scan coverage. One exception is `check_subdomain_takeover`, which runs separately inside `scan_domain` despite a false flag. `_meta.tier` identifies the scoring tier. `_meta.paidOnly` flags a paid access requirement.

<details>
<summary>All public tool names by workflow</summary>

**Assessment and comparison**

`get_access_context`, `scan_domain`, `batch_scan`, `batch_scan_start`, `batch_scan_status`, `batch_scan_findings`, `count_cohort_fields`, `compare_domains`, `compare_baseline`, `explain_finding`

**Email authentication**

`check_mx`, `check_spf`, `check_dmarc`, `check_dkim`, `check_mta_sts`, `check_subdomailing`, `check_mx_reputation`

**Infrastructure**

`check_dnssec`, `check_ssl`, `check_ns`, `check_caa`, `check_http_security`, `check_dane`, `check_ptr`, `check_dane_https`, `check_svcb_https`, `check_srv`, `check_zone_hygiene`, `check_resolver_consistency`, `check_dnskey_strength`, `check_subdomain_takeover`, `check_authoritative_dns_infra`, `check_root_server_set`

**Brand threats**

`check_bimi`, `check_tlsrpt`, `check_lookalikes`, `check_shadow_domains`

**DNS hygiene**

`check_txt_hygiene`

**Remediation**

`generate`, `validate_fix`

**Intelligence**

`get_domain_rank`, `get_benchmark`, `get_provider_insights`, `assess_spoofability`, `map_supply_chain`, `analyze_drift`

**Domain and certificate evidence**

`resolve_spf_chain`, `discover_subdomains`, `list_certificates_issued`, `correlate_certificates`, `map_compliance`, `sge_quickscan`, `prioritize_portfolio_leads`

**Additional checks and lookups**

`simulate_attack_paths`, `check_rbl`, `cymru_asn`, `rdap_lookup`, `check_nsec_walkability`, `check_dnssec_chain`, `check_agent_discovery`, `check_llms_txt`, `check_fast_flux`

**Hosted investigation jobs**

`scan_buckets_start`, `scan_buckets_status`, `scan_buckets_findings`, `osint_investigate_domain_start`, `osint_investigate_infrastructure_start`, `osint_investigate_supply_chain_start`, `osint_investigate_username_start`, `osint_investigate_email_start`, `osint_investigation_status`, `osint_investigation_report`

**Discovery**

`discover_brand_domains`, `discover_brand_domains_start`, `discover_brand_domains_status`, `discover_brand_domains_findings`

**Brand audits and watches**

`brand_audit_single`, `brand_audit_batch_start`, `brand_audit_status`, `brand_audit_get_report`, `list_brand_audit_watches`, `register_brand_audit_watch`, `delete_brand_audit_watch`

</details>

### Authoritative DNS infrastructure

`check_authoritative_dns_infra` and `check_root_server_set` use direct DNS over TCP from a single vantage point. `check_ns` also contacts nameservers directly. For authenticated callers, `check_authoritative_dns_infra` also tests zone transfer refusal without retrieving zone data. Deployments without the infrastructure probe report missing measurements as inconclusive. See the [scoring guide](docs/scoring.md) for coverage limits.

### Brand-discovery modes (`discover_brand_domains` / `brand_audit_*`)

Self-hosted discovery uses `classic`. The `tiered` mode depends on private BlackVeil services. Some hosted tools require additional infrastructure and may be unavailable locally.

## CLI

Install Node.js 22.13.0 or newer for the CLI or local stdio server. The `blackveil` command uses the hosted endpoint. The `blackveil-dns-mcp` command runs the local stdio server. Check the [published package](https://www.npmjs.com/package/blackveil-dns) for the available version. Releases can lag this repository.

```bash
npm install -g blackveil-dns
blackveil --help
blackveil scan example.com
```

Replace `example.com` with a domain you are authorized to assess. Supply a key through `BLACKVEIL_API_KEY` for keyed quotas. The CLI also supports policy checks, drift comparisons and evidence verification. For CI, see [BlackVeil DNS Action](https://github.com/MadaBurns/blackveil-dns-action).

### Take a scan to your next business review

Full scan reports suggest an owner and a next step for up to three findings, ranked by severity with one per control. For a printable copy, save the scan once and generate a business brief locally.

```bash
blackveil scan example.com --format evidence --out scan.json
blackveil evidence brief scan.json --out brief.html
```

Open `brief.html` in a browser. Agree on an owner for each item, then rerun the scan after changes take effect. Keep the original snapshot for the complete findings. The brief omits raw finding details but includes the domain and finding titles, so review it before sharing.

The second command works offline and checks the snapshot digest for changes. The digest cannot establish who created the file. Incomplete scans still produce a brief marked **Review pending** and return exit code `4`. A digest mismatch returns `1` without writing a brief.

### Run a monthly business security review

Keep dated evidence files for domains you are authorised to assess. A supplier can also provide a saved scan. Pass the files from a completed UTC calendar month and, optionally, the immediately preceding month to the offline review.

```bash
blackveil evidence review 2026-11 october.json november.json supplier-november.json --out review.html
```

The review groups up to 250 files by domain, counts distinct days sampled, and compares the latest supplied observations. It withholds changes when coverage, scoring versions, configuration or endpoint differ. Only supplied domains appear. Include earlier evidence to surface missing follow-ups. A missing current snapshot or incomplete current scan returns `4` and writes the report. Duplicate domain timestamps, dates outside the two months and integrity failures stop the export.

Use the first page to decide which domains need attention. Use the domain pages to record owners, deadlines and rechecks. Retain the original evidence with the digest list for renewal or supplier reviews. Review the domain list and findings before sharing any portion externally.

### Onboard suppliers and prepare for renewal

In **Security trends → Renewal calendar**, schedule insurance renewals and supplier reassessments. Outstanding actions come from the remediation register. Saved monthly reviews need management approval by the seventh of the following month. Export the private agenda with **Export for CLI**.

```bash
blackveil renewals reminders --file renewals.json
blackveil renewals export --file renewals.json --out renewals.ics
blackveil evidence review 2026-11 november.json --calendar renewals.json --out monthly.html
```

Run the first command daily against a fresh export for overdue, undated and next 30 days of work in JSON. Calendar imports include display alarms 30, 7 and 1 day before each dated event. Calendar clients may ignore alerts. Replace old imports when work changes. The offline commands never send email or approve reviews.

### Subscribe and escalate overdue work

In **Security trends → Renewal calendar**, a verified workspace manager can create one private subscription URL. Subscribe by URL in a calendar app, or store the URL as the secret environment variable `BLACKVEIL_RENEWALS_URL` for the CLI. It expires after one year. Rotating or revoking it stops future reads. Anyone with the link can see dates, categories and opaque item references. Calendar apps set their own refresh schedule.

```bash
blackveil renewals reminders --live
blackveil renewals export --live --out calendar.ics
blackveil evidence review 2026-11 november.json --live --out monthly.html
```

Each live invocation fetches current dates once. Subscriptions omit identities, evidence and private policy settings, so live CLI reminders use the default 30-day window and first overdue day. The CLI never sends mail.

### Assign work and review completion

Managers can assign each calendar item to a verified workspace member. Only that person can acknowledge it and record a redacted evidence ID such as `TICKET-123`. Completing a renewal or supplier reassessment closes its calendar entry. Remediation evidence still requires verification in the register. Only managers can sign reviews.

Enable daily delivery separately. Managers can set reminder lead time (0–90 days), overdue escalation (1–30 days) and acknowledgement time (1–30 days). The defaults are 30, 1 and 3 days respectively. Unacknowledged assignments enter reminders immediately. Missed acknowledgements and overdue thresholds trigger management escalation.

Use the manager’s private **Export for CLI** file with `renewals reminders --file renewals.json` for personal assignments and policy-aware `managementEscalations`. Pass the same file to `evidence review` with `--calendar renewals.json` for open assignments at export and outcomes in the requested UTC month. Keep both files private. Evidence IDs point to records held elsewhere and do not establish independent verification.

### Inspect a private evidence pack

Under **Security trends → Evidence vault**, managers can upload monthly records and assignees can upload files for their own insurance or supplier tasks. Use a redacted PDF, PNG or UTF-8 text file up to 2 MiB. An independent manager must inspect it and record a decision. Use the verified evidence ID when completing the matching task.

Uploads enter quarantine. Only a clean scan of the exact bytes permits download or review. A manager can retry unavailable scans and scan older files. Detected files remain blocked. Export a signed monthly pack or a pack for one renewal or reassessment. Each private JSON volume contains a manifest and up to four current, verified attachments encoded in base64. Pending, blocked, rejected and expired records appear as gaps. Store packs privately.

Set `BLACKVEIL_VAULT_PUBLIC_KEY` to the trusted Ed25519 public key (base64 SPKI). Confirm its SHA-256 fingerprint separately with the issuer. The verifier never trusts a key supplied by a pack. Unsigned v1 packs must be re-exported. Recipients can also open `/evidence/verify` on the trusted BlackVeil site to verify one volume locally in their browser.

```bash
blackveil vault verify pack.json
blackveil vault verify volume-1.json volume-2.json
blackveil vault scan pack.json
blackveil vault verify pack.json --sha256 "$EXPECTED_MANIFEST_DIGEST"
blackveil vault extract pack.json "$EVIDENCE_ID" --out attachment.bin
blackveil evidence review 2026-11 november.json --pack monthly-pack.json --out review.html
```

Verification runs offline and checks the signature, manifest and each attachment hash. The optional digest pins a specific volume. Use `vault scan` for an additional local ClamAV pass over included bytes. Exit 1 indicates failed verification or a detection, 3 includes scanner failures and 4 flags gaps, expiry or missing volumes. Extraction requires a current record and a new output path. Monthly HTML contains metadata only. A valid signature confirms issuer integrity, without guaranteeing file safety.

Managers can issue a private external snapshot for auditors (monthly), insurers (one policy) or suppliers (one reassessment). Review the file labels and contents first. Snapshots omit internal notes and personal identifiers from the decision fields. Deliver the URL and random access code separately. Anyone with both can download until revoked or expired. Access ends after 1, 3 or 7 days or the earliest selected file expiry. Revocation cannot recall downloaded files.

#### Continuous control evidence

Workspace managers can schedule one daily collection per eligible source under Trends → Evidence vault. Select monthly evidence or an active insurance or supplier deadline, plus an optional audit date. Enable calendar reminders for manager alerts. The hourly worker reads existing connected Microsoft 365 scan results (up to seven days old), same-workspace PSA ticket delivery receipts or open remediation deadlines. It never initiates new Microsoft scans or changes tickets. Empty, stale and incomplete sources need review. The collector checks up to ten connected organisations and 500 observations per source.

The vault captures a new 30-day snapshot on changed results, at month boundaries, seven days before expiry and within 14 days of the next deadline. Each capture consumes an entry in the 200-record vault and requires a clean malware scan and independent approval. Missing access, storage errors and quarantine remain visible. Stopping a schedule retains its history.

```sh
blackveil vault controls monthly.json --require m365,remediation --through 2027-01-31
```

Supply all signed volumes. The command checks the latest capture per source and obligation within this pack. Exit 4 flags missing requested sources, missing volumes, no controls, failures, unknowns, pending approval, expired sharing or evidence that will lapse by the requested UTC date. Omit `--through` to check today. The result describes signed observations only. It cannot detect a newer workspace event or predict future control performance. Use `vault verify` for integrity independently of the control outcome.

#### Automated corrective actions

Daily collection opens one calendar action per failed Microsoft 365 organisation and check, uncertain PSA delivery or overdue remediation record. Select a verified member and a 1–90 day target on the schedule. Existing schedules default to the scheduling manager and seven days. Earlier upcoming renewal or audit dates shorten the target. Managers can reassign actions. Stopping collection pauses follow-up and retains open tasks.

The owner acknowledges the task and fixes the source. A later observation must match the original record. Microsoft 365 requires an explicit clear result, PSA delivery requires a confirmed ticket ID, and overdue remediation requires verified status. Moving the due date, accepting a risk or removing a record cannot establish resolution. A separate manager reviews the scanned proof. The next successful check confirms the source result and attachment integrity before closing the task with its vault reference. A recurrence opens a new action.

```sh
blackveil vault remediation monthly.json --require m365,remediation --through 2027-01-31
```

This offline report lists signed corrective observations, deadlines, evidence IDs and next steps. Exit 4 includes missing corrective evidence or unresolved controls. A verified proof describes the attached observation. Confirm acknowledgement and final closure against the workspace calendar. External shares omit action owners. The collector reads connected records and does not change Microsoft settings, create tickets or modify source approvals.

#### Approval-based Microsoft fixes

In Trends → Evidence vault → Change approvals, the acknowledged assignee proposes a change. An independent verified workspace manager has one hour to review the organisation, exact policy, impact and optional ticket request. The web Worker supports two commercial Microsoft 365 controls. It can disable default user tenant creation and restrict anonymous SharePoint sharing to authenticated external sharing. Each request starts from the matching failing setting. No user-supplied Graph path, tenant or patch is accepted.

This feature is disabled without a separate web Worker secret `CONTROL_FIX_GRAPH`. Provision a JSON array of objects with `workspace` (BlackVeil workspace ID), `org` (connected Microsoft tenant UUID), `client` (dedicated application UUID) and `secret` (application credential). Keep the value in secret storage. Grant only the required Graph application permissions with administrator consent. See [authorization policy](https://learn.microsoft.com/en-us/graph/api/authorizationpolicy-update?view=graph-rest-1.0) for `Policy.ReadWrite.Authorization` and [SharePoint settings](https://learn.microsoft.com/en-us/graph/api/sharepointsettings-update?view=graph-rest-1.0) for `SharePointTenantSettings.ReadWrite.All`. Validate the selected policy in a test organisation first. Existing read-only scan credentials stay separate.

Approval reserves one write and checks the setting again. The Worker sends If-Match when the provider supplies an ETag. Without a version tag the comparison and write are separate operations. A failed or ambiguous response triggers readback. Rechecking never repeats the patch. While the action remains open, a manager can request restoration within 24 hours of approval. A second manager must confirm within one hour and before the 24-hour limit. Restoration reopens the original exposure and stops on changed values or conflicting available versions.

Optional ConnectWise or HaloPSA sync creates a correlated ticket at approval and reads back the linked ticket and provider status ID when available. Rechecks are read-only. Reconcile unconfirmed delivery in the PSA before intervening. BlackVeil does not automatically close external tickets. Daily collection checks the setting and ticket again while the assignment remains active. Resolution requires a later clear Microsoft scan and independently verified proof.

```sh
blackveil vault change change.json
blackveil vault change change.json --pack evidence.json
```

Download the private signed receipt as a manager. The first command checks signature, approvals and recorded readback using the trusted vault key. The second also requires a matching reviewed observation from the same workspace, action, control and owner in the supplied internal volume. Exit 4 means the requested checks are incomplete, including pending rollback or an unconfirmed ticket. Receipts describe a point in time and cannot authenticate the current live setting.

#### Security operations centre

Workspace owners and admins with trend analysis can open Analytics → Trends → Operations. The dashboard refreshes stored readings every minute while visible. Editing a disruption scenario pauses refresh. Save before exporting a signed snapshot. Gross exposure combines lost contribution over the selected hours with one-off recovery costs. It does not estimate the likelihood of an incident or an insurance payout.

Use the trusted vault public key described above and check the workspace and capture time. Treat snapshots and reports as confidential. They include financial assumptions and operational counts, excluding questionnaire answers and evidence files.

```sh
blackveil operations operations.json
blackveil operations operations.json --out briefing.html
```

The first command emits verified JSON. The second creates a printable offline briefing. Exit 1 indicates verification failure. Exit 4 still emits the report and flags a capture over 24 hours old, missing sections or scenario, unavailable renewal evidence counts, an unavailable archive, or unassessed, stale, unknown or unverified control readings. Exit 0 describes completeness at capture. Failed checks can still require action. Collection freshness is 36 hours with up to seven days for underlying Microsoft observations. Review approvals in the workspace before acting.

#### Incident response

**Native notifications and on-call handoffs**

Apply platform migration 0158 after 0157. Configure the same dedicated random 32-byte base64 `INCIDENT_CHANNEL_KEY` secret on the app and ops Workers. The optional `INCIDENT_CHANNEL_KEY_PRIOR` permits reads during rotation. Reconnect and verify destinations under the new key before retiring the old one. Keep credentials out of exported policies.

1. Open Incident response → Notification channels. Managers connect the workspace Slack app with its bot token and signing secret, or Twilio with the account SID, auth token and Messaging Service SID. Replacing a provider clears its destinations. Use the displayed HTTPS callback for Slack interactivity and the Twilio Messaging Service incoming POST webhook.
2. Each responder registers their own Slack member ID, private Teams workflow URL or consenting mobile number in international format and enters the verification code within ten minutes. The Teams workflow uses the incoming Teams webhook trigger with Anyone authentication and posts the received Adaptive Card to a private chat. Use a two-way Twilio sender. Treat workflow URLs as secrets.
3. In Response settings → Notifications enable the verified channels and assignment notices. Under Response team order the responders. Under Escalation set unanswered minutes, then publish. New policies propose five minutes. Zero disables handoffs. Earlier policies without this field keep their existing behaviour.
4. Accept from the Slack button, the signed-in Teams confirmation or an SMS reply containing ACK and the alert code. Provider actions are tied to the verified identity and current assignment. They expire after 24 hours. Only the current responder can acknowledge. A link preview never takes responsibility.

The five-minute sweep skips unavailable or previously tried responders. The management deadline remains in force. A provider accepting a message does not acknowledge an incident. Check the queue when delivery is uncertain. Simulate routing with `blackveil response-policy simulate policy.json` before go-live. Simulation assumes the listed members are eligible and performs no sends.

After applying platform migrations 0156 and 0157 in order, verified owners and admins can open Settings → General → Incident response settings or select Response settings in the incident queue. Start with the small-team or weekly-rotation preset, review the routing preview and publish. Each new incident retains its original policy. Existing incidents and workspaces without a custom policy keep their previous behaviour. Check the availability of named approvers before changing membership.

Choose a priority order or a Monday 00:00 UTC rotation of up to ten responders. Critical alerts always qualify. High alerts are optional and have separate deadlines. Select management recipients, reminder intervals, email and signed webhook delivery for assignment, approval and overdue events. Webhooks require a subscribed endpoint for `incident` events or all events. The in-app queue remains available. Custom instructions cover five stages across three playbooks. Recovery can require two distinct managers, exclude the restorer and require an evidence reference. References are recorded as text.

Create, validate and rehearse a private JSON draft locally. The simulation uses the current UTC time and sends nothing.

```sh
blackveil response-policy init --out policy.json
blackveil response-policy check policy.json
blackveil response-policy simulate policy.json credential_breach
```

Import the draft on the Start step. The workspace checks current roles and webhook availability at publication. Keep exported files private because they may contain member IDs and internal instructions.

**Default workflow**

Open Alerts → Incident response. Platform migration 0156 turns newly admitted, unsuppressed critical tenant alerts into incidents. The first eligible owner by ID takes responsibility, falling back to an admin. Managers can assign another verified workspace member. If nobody qualifies the incident stays unassigned. The queue polls every 15 seconds while visible and pauses during edits.

Each step has its own target from entry. Acknowledge within 15 minutes, contain within an hour, record restoration within four hours, verify within 24 hours and review within seven days. Managers attest recovery and record impact, cause, lessons, a preventive action, owner and due date. Failed checks return to containment. The response timeline records attestations and evidence references. It does not execute changes or test services.

The ops Worker checks up to ten due incidents every five minutes. Configure the existing email Worker for assignment notices, verification requests and overdue management reminders. Delivery can lag under load. Management notices go to up to ten eligible managers. Overdue reminders repeat daily while a stage remains unresolved.

Managers can download a signed handoff. Protect it like an incident log. It includes private notes, workspace and user identifiers. Verify offline with the trusted vault public key and compare the workspace and capture time before acting.

```sh
blackveil incidents incident.json
blackveil incidents incident.json --out response.txt
```

The default output is JSON. Text output includes the playbook, recovery times and review history. Exit 4 means the incident remains open or lacks a closing review, exit 1 indicates verification failure. Open handoffs older than 15 minutes are marked stale.

#### Scanner and signer setup

Run `node scripts/vault-scanner.mjs` as an isolated unprivileged service with a maintained ClamAV installation, updated virus databases and a dedicated randomly generated `VAULT_SCAN_TOKEN` of at least 32 characters. It listens on loopback port 8789 by default. Place it behind a private HTTPS proxy that limits request size, disables body and credential logging, and forwards POST requests to `/scan`. Configure the web Worker with that exact HTTPS endpoint as `VAULT_SCAN_URL` and the matching token as a secret. The scanner accepts one file at a time. Retry quarantined uploads after outages or busy responses.

Provision a dedicated Ed25519 key pair in the web Worker. Use base64 PKCS#8 for the secret `VAULT_SIGNING_KEY` and base64 SPKI for `VAULT_SIGNING_PUBLIC_KEY`. Keep private keys outside source control. Archive trusted public keys for previous exports before rotating. Reissue shared links after rotation. Missing or mismatched keys disable signing.

### Prepare a supplier register and insurance questions

Create a text file with one supplier per line. The name and category are optional.

```text
supplier.example.test | Example Services | Billing
partner.example.test | Example Partner | Hosting
```

```bash
blackveil suppliers onboard --file suppliers.txt --out suppliers.json
blackveil evidence review 2026-11 november.json --file suppliers.json --insurer chubb-nz --out renewal.html
```

The first command normalises up to 20 distinct domains offline. Paste the JSON into **Vendor inventory → Onboard a supplier register** in an entitled BlackVeil workspace to create internal checklists. Neither step contacts suppliers. The review includes registered domains even without scan evidence.

Choose `chubb-nz` or `aig-nz` for selected New Zealand insurance preparation questions. Confirm the current form with your broker. Answers are never inferred from DNS or submitted. Use **Save private copy** in a browser to download an editable HTML copy containing the entered answers and follow-up notes in plain text. Keep it in approved private storage. Snapshot digests cover original evidence only.

<details>
<summary>Automation and exit codes</summary>

Set `BLACKVEIL_MCP_URL` to override the endpoint. HTTPS is required except on loopback. Use `--format json` for structured output or `--format evidence` for an evidence file. Use `--fail-below` or `--policy` to enforce a threshold.

Exit codes distinguish success (`0`), verified policy or integrity failure (`1`), invalid input (`2`), authentication, quota or transport errors (`3`) and incomplete evidence (`4`). Treat incomplete evidence as unresolved.

</details>

## REST / HTTP

Use `https://www.blackveilsecurity.com` for REST requests. The [public API specification](https://www.blackveilsecurity.com/openapi.json) covers single checks at `POST /api/v1/tools/lookup`. The full scan endpoint `POST /api/scan/v1/scan` requires a tenant API key and an eligible plan. An MCP key alone does not grant REST scan access.

## Operator configuration

Use Node.js 26 for local development. Run `npm ci` and `npm run build` from the repository root. See [contributing](CONTRIBUTING.md), [testing](docs/testing.md) and the [operator runbook](docs/operator-runbook.md).

### Detailed analytics capture

Review [what the hosted server logs](docs/client-setup.md#what-the-hosted-server-logs-about-you) before sending data. Operators can configure [analytics and retention](docs/operator-runbook.md#detailed-analytics-capture).

### Internal analytics endpoints

[Internal analytics](docs/operator-runbook.md#internal-analytics-endpoints) require separate operator credentials.

## Responsible use

Assess only domains you own or have explicit permission to test. Some checks contact DNS servers and web hosts directly. Scans do not change target configuration. Registering or deleting a watch does change monitoring state. Follow [coordinated disclosure](https://www.cisa.gov/coordinated-vulnerability-disclosure-process) for third-party findings.

## Self-hosting and license

The supported self-hosted option is the stdio server for non-commercial use. The Worker configuration depends on private bindings. Under [BUSL-1.1](LICENSE), commercial embedding or providing paid hosting to third parties requires a [commercial licence](https://blackveilsecurity.com/contact). Each version converts to MIT on March 17, 2030 or the fourth anniversary of its first public distribution, whichever comes first.

## Support

[Issues](https://github.com/MadaBurns/bv-mcp/issues) · [Report a vulnerability privately](SECURITY.md) · [Support on Ko-fi](https://ko-fi.com/madaburns)

[BlackVeil in the media](https://www.blackveilsecurity.com/press) · [Email and DNS discussion on Modern Cyber](https://www.firetail.ai/modern-cyber-podcast/soren-brandbyge-adam-burns-on-email-and-dns)

Maintained by [BlackVeil](https://blackveilsecurity.com) in New Zealand. [Privacy](https://www.blackveilsecurity.com/privacy) · [Terms](https://www.blackveilsecurity.com/terms)
