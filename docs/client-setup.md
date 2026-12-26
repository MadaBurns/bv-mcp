# Client Setup

This document defines MCP client integration for `bv-mcp`.

Important: you do not need to install an npm package to use the hosted MCP service from an editor.

npm packages:

- `blackveil-dns` (the root package) is bin-only. In this repository it ships the `blackveil-dns-mcp` stdio bin and the `blackveil` CLI bin; npm can be behind this repository: check the registry (`npm view blackveil-dns version bin`) for the published version and the bins it carries. It has no `main` or `exports`, so there is no library import from it.
- The reusable library (check functions, scoring, schemas) is the separate `@blackveil/dns-checks` package. The published version is whatever the registry reports (`npm view @blackveil/dns-checks version`), and `packages/dns-checks` in this repository may be ahead of it.

The npm packages can lag this repository; compare the registry version with `packages/dns-checks/package.json`, and build from this repository if you need current behavior. For CI, use [blackveil-dns-action](https://github.com/MadaBurns/blackveil-dns-action), which calls the hosted endpoint and needs no npm package.

## Endpoint

Default hosted Streamable HTTP endpoint:

`https://dns-mcp.blackveilsecurity.com/mcp`

For MCP clients, configure this endpoint directly. To limit discovery to the single-domain workflow, use `https://dns-mcp.blackveilsecurity.com/mcp?tool_profile=core` on every Streamable HTTP request. Reconnect to the default URL for the complete catalogue. The profile preserves permissions, limits and authentication requirements.

After connecting, start a new chat. Substitute a domain you own or have permission to assess for `example.com`.

> Use BlackVeil to check DMARC on example.com. Show me the policy, whether it is inherited, and any evidence gaps.

Confirm the client calls `check_dmarc`. A tool list on its own only confirms discovery. If the assistant answers from general knowledge, [troubleshoot the connection](troubleshooting.md).

Building the service into a product or a scheduled pipeline (storing scores, handling partial scans, batch jobs, retries, and authority to scan) is covered in the [integrator guide](integrator-guide.md).

## Secret Hygiene (Required)

- Never hardcode API keys in scripts, config examples, docs, or committed files.
- Keep local keys in `.dev.vars` (or equivalent local-only secret store) and keep those files gitignored.
- If a key is exposed, rotate immediately and update all client configs.
- Before committing, run a quick secret scan (`gitleaks detect` and/or targeted `rg` checks).
- Use placeholder values such as `YOUR_API_KEY` in documentation only.


## Transport Options

- `Streamable HTTP`:
  - endpoint: `https://dns-mcp.blackveilsecurity.com/mcp`
  - protocol: JSON-RPC 2.0 over HTTP
  - content type: `application/json` for `POST /mcp`
  - after `initialize`, send the returned `Mcp-Session-Id` on every `POST`, `GET`, `DELETE`, and notification request
  - send the negotiated version as `MCP-Protocol-Version`; invalid or unsupported versions return HTTP `400`
  - when reconnecting a resumable SSE stream, clients may send `Last-Event-ID`
- `Native stdio`:
  - install/run via the `blackveil-dns` npm package
  - executable: `blackveil-dns-mcp`
- `Legacy HTTP+SSE`:
  - bootstrap stream: `GET https://dns-mcp.blackveilsecurity.com/mcp/sse`
  - message endpoint: `POST https://dns-mcp.blackveilsecurity.com/mcp/messages?sessionId=...`

Modern MCP clients should prefer Streamable HTTP. Use stdio for local-only clients and the legacy HTTP+SSE endpoints only for older clients that have not migrated.

If a request with a session ID returns HTTP `404`, the session has expired or was terminated. Discard that ID and send a new `initialize` request without a session header. A notification is fire-and-forget at the JSON-RPC layer, but it is still an HTTP request and must carry the active session ID.

## Codex CLI

Check the existing servers with `/mcp` in Codex. If BlackVeil is absent, add it once from your terminal.

```bash
codex mcp add blackveil-dns --url https://dns-mcp.blackveilsecurity.com/mcp
```

If you have a key, set `BV_API_KEY` in the environment where you start Codex and append `--bearer-token-env-var BV_API_KEY` to the command. Supply the variable name only. Start a new session and use the first prompt above. See the [Codex MCP guide](https://learn.chatgpt.com/docs/extend/mcp#streamable-http-servers).

## VS Code / GitHub Copilot

**Native Copilot** · Select Copilot in chat. Run **Chat: Open Customizations → MCP Servers → Add Server**. Enter the hosted URL and choose **Global → Copilot Global** for personal use. Check the tool list in the session and approve only the calls you expect.

For manual setup, use `$COPILOT_HOME/mcp-config.json` (default `~/.copilot/mcp-config.json`). Merge the entry into any existing `mcpServers` object.

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "type": "http",
      "url": "https://dns-mcp.blackveilsecurity.com/mcp",
      "tools": ["*"]
    }
  }
}
```

For key access, set `BV_API_KEY` in the runtime environment and add `"headers": {"Authorization": "Bearer ${BV_API_KEY}"}` to the server entry. See the [VS Code MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) for supported destinations and how to verify a call.

**Editor-managed Local sessions** · Only use the following `servers` format if your session reads `.vscode/mcp.json`.

```json
{
  "servers": {
    "blackveil-dns": {
      "type": "http",
      "url": "https://dns-mcp.blackveilsecurity.com/mcp"
    }
  }
}
```

**Local sessions with an API key** · Use the editor’s password prompt.

```json
{
  "servers": {
    "blackveil-dns": {
      "type": "http",
      "url": "https://dns-mcp.blackveilsecurity.com/mcp",
      "headers": {
        "Authorization": "Bearer ${input:bv-api-key}"
      }
    }
  },
  "inputs": [
    {
      "id": "bv-api-key",
      "type": "promptString",
      "description": "BlackVeil DNS API key",
      "password": true
    }
  ]
}
```

## Claude Desktop

No npm install required.

1. Open [BlackVeil DNS Security in Claude](https://claude.ai/directory/blackveil-dns). If needed, choose **Connect** or **Install** and review the permissions. In a managed workspace, an owner may need to enable the connector first.
2. In a new chat, choose **+ → Connectors** and turn on BlackVeil. Approve only the calls you expect.
3. Try the first prompt above. Look for the tool call and the policy or a clear explanation of what could not be checked.

**Manual setup** · If you need a different authentication method or profile, use [Claude’s connectors page](https://claude.ai/customize/connectors). Choose **+ Add → Add custom connector** (or **Custom → Web**), name it `BlackVeil DNS` and enter the hosted URL above. Avoid adding duplicate servers.

Select the sign-in method for your account. For an individual API key, select **API key → Send as → Authorization: Bearer** if available. Enter only the key in the secret field. Claude adds the prefix. An organisation-wide key can give other members its privileges. Prefer individual OAuth where available and never put an operator key in shared settings. See [Anthropic’s custom connector guide](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).

### Local stdio on Desktop

For a local process, open **Settings → Developer → Edit Config** and add the server below to `claude_desktop_config.json`. This option requires Node.js 22.13.0 or newer and npm.

**macOS and Linux** · Run `command -v npx` to find the executable. Replace the example Homebrew path with the absolute path it returns.

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "type": "stdio",
      "command": "/opt/homebrew/bin/npx",
      "args": ["-y", "--package", "blackveil-dns", "blackveil-dns-mcp"]
    }
  }
}
```

**Windows:**

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "--package", "blackveil-dns", "blackveil-dns-mcp"]
    }
  }
}
```

> Use bare `"command": "npx"` on Windows — do not use the full path. If bare `npx` still fails, create a wrapper `.bat` file — see [Troubleshooting § Windows](troubleshooting.md#3-windows-cprogram-is-not-recognized) for the fix and other options.

After editing the config, fully restart Claude Desktop. If you already have other servers, merge `"blackveil-dns"` into your existing `"mcpServers"` object — don't paste a second `{ }` wrapper.

## Claude Mobile (iOS / Android)

Open the [directory listing](https://claude.ai/directory/blackveil-dns) in Claude and follow **Connect** or **Install** if offered. [Mobile installation is in beta](https://support.claude.com/en/articles/11176164-use-connectors-to-extend-claude-s-capabilities). For custom connections, use [web or Desktop](#claude-desktop) with the same account and workspace. Start a new mobile chat and check **+ → Connectors**. Try the first prompt above. If the reply is long, ask for a short summary with the policy and any evidence gaps.

## Claude Code

Check `/mcp` first. A connector enabled in Claude may already be available in your session. An explicitly configured server at the same URL can take precedence. See [Claude Code MCP configuration](https://code.claude.com/docs/en/mcp).

**Free tier** · Choose one of the following options.

For project-level sharing, add this to `.mcp.json` in the repository root.

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "type": "http",
      "url": "https://dns-mcp.blackveilsecurity.com/mcp"
    }
  }
}
```

Or add a personal entry for the current project from the CLI.

```bash
claude mcp add --transport http blackveil-dns https://dns-mcp.blackveilsecurity.com/mcp
```

**With an API key** · Set `BV_API_KEY` before starting Claude Code. The client expands the variable when it reads the file. Keep only the variable reference in `.mcp.json`.

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "type": "http",
      "url": "https://dns-mcp.blackveilsecurity.com/mcp",
      "headers": {
        "Authorization": "Bearer ${BV_API_KEY}"
      }
    }
  }
}
```

Use one authentication method per server entry.

If `.mcp.json` is committed in your project, keep it on the free-tier URL or reference the environment variable as above, never a literal key. Put live keys in user-level client settings or a local ignored override, not in a tracked repository file.

> **Note:** Hosted production rejects `?api_key=` credentials (they are ignored and the request proceeds as free tier). Self-hosted or legacy deployments can keep that fallback only by leaving `REJECT_QUERY_API_KEY` unset or false.

Important: if you script this setup, source the key from environment (`BV_API_KEY`) and avoid embedding token literals in shell history. `mcp-remote` and `npx` add a local bridge process, so native HTTP, with or without `--header`, is preferred.

## Smithery

[Smithery retired its proxy and CLI](https://www.smithery.ai/future) on October 31, 2026.
Replace the old proxy URL with the direct Streamable HTTP endpoint
`https://dns-mcp.blackveilsecurity.com/mcp`. Reconnect using the [authentication options](#authentication) supported by the client.

## Cursor

For the [Grok Build Agents Window](https://docs.grok.com/build/agents-window/mcp) (formerly Cursor), use `.cursor/mcp.json` in a project or `~/.cursor/mcp.json` for your own editor across projects. Hosted cloud agents use separate settings.

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "url": "https://dns-mcp.blackveilsecurity.com/mcp"
    }
  }
}
```

**With an API key** · Set `BV_API_KEY` in the editor environment.

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "url": "https://dns-mcp.blackveilsecurity.com/mcp",
      "headers": {
        "Authorization": "Bearer ${env:BV_API_KEY}"
      }
    }
  }
}
```

## Windsurf

For [Devin Desktop](https://devin.ai/desktop) (formerly Windsurf), use the [Devin Local configuration](https://docs.devin.ai/desktop/devin-local/customizations#mcp-servers). Choose `.devin/mcp_config.local.json` for a private project override or `~/.config/devin/mcp_config.json` for your user account. Check the [version-specific instructions](https://docs.devin.ai/cli/extensibility/mcp/configuration) if your client predates the separate MCP config file.

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "url": "https://dns-mcp.blackveilsecurity.com/mcp",
      "transport": "http"
    }
  }
}
```

## Prompting Tips

If your client does not route short prompts, name the tool and replace `example.com` with a domain you have permission to assess.

- `Use scan_domain to scan example.com`
- `scan example.com` (server alias for `scan_domain`)
- `Run check_dmarc for example.com`
- `Run check_dkim for example.com`

For chat-style clients, shorthand `scan <domain>` is supported.

### Alias Support

`tools/call` accepts a narrow alias for convenience:

- `scan` -> `scan_domain`

Canonical tool names from `tools/list` remain unchanged.

Important: raw JSON-RPC `tools/call` still requires `params.name` to be a tool identifier (`scan` or `scan_domain`), not a full phrase such as `scan example.com`.

### Refreshing the tool list

MCP clients fetch `tools/list` once when they connect and cache it for the lifetime of that connection. The tool set is static per deployment, so the server does not emit `tools/list_changed` notifications. To pick up tools added or removed by a server update, reconnect or restart your MCP client. This is why a client may briefly show a previous tool count right after a server update until it reconnects.

## Authentication

Authenticated requests bypass per-IP rate limits and apply the caller's tier quota. Hosted production supports:

- **Bearer Token**: `Authorization: Bearer <YOUR_API_KEY>`
- **OAuth 2.1** (authorization code + PKCE) — optional operator-enabled flow. See the [OAuth 2.1](#oauth-21) section below.

The `?api_key=<YOUR_API_KEY>` fallback is legacy/self-host compatibility only. Hosted production sets `REJECT_QUERY_API_KEY=true`, so URL credentials are ignored and the request proceeds as unauthenticated/free tier.

Clients that cannot set `Authorization` can send `X-API-Key` instead. Bearer credentials take precedence when both are present.

**Important:** if your client has a `headers` field or a `--header` option, use it; Claude Code has both (see its section above). Use OAuth-capable hosted connectors where available. Use a local bridge only if the client requires one.

Do not configure both legacy `?api_key=` and `Authorization` for the same server. A stale placeholder in either location can make startup fail with `401 Unauthorized` or silently drop to the free tier, depending on deployment flags.

### Large subdomain takeover inventories

The public `/mcp` endpoint accepts at most **10,240 bytes for the entire request body**, including the JSON-RPC envelope. `check_subdomain_takeover` sweeps names under the same registered domain as `domain`; other names are reported as not swept, so use one call per domain. Although it accepts up to 1,000 entries in its `subdomains` argument, a large inventory can exceed that byte limit and receive HTTP **413** before the tool runs.

Split inventories into separate calls, starting with about **200 names per call**. This is a starting size, not a guaranteed limit: long names and extra arguments consume more bytes. Measure the UTF-8 size of the serialized JSON-RPC body (for example, `new TextEncoder().encode(JSON.stringify(request)).byteLength`) and reduce each chunk until it is below 10,240 bytes. Keep the original `domain` and explicitly pass each chunk as `subdomains`; do not retry a rejected request by dropping that argument, which selects the built-in list instead.

For each response, inspect the findings' sweep metadata: `sweepSource` should be `caller`, and `sweptCount` describes that chunk's coverage. Account for `requestedCount`, `truncatedTo`, `aRecordVectorSampledTo`, and `partial` where present; retain findings and coverage from every chunk. A clean result for one chunk does not establish that the remaining inventory was assessed. Each call remains subject to the tier's quotas and tool limits.

### Static API Key Tiers

Static API keys via `Authorization: Bearer` authenticate as a specific tier:

| Tier | Quota | Use Case | How to get it |
|---|---|---|---|
| free | Anonymous (no key): 25 `scan_domain` scans/day per IP (per /64 network for IPv6), at most 12 distinct domains/day, 3 concurrent. With a free key: 50/day per tool, with no separate total across tools. High-cost tools have tighter per-tool limits; `batch_scan` and other multi-domain/offensive tools require a paid tier (developer+). | Public testing (e.g. Claude.ai web) | Connect without a key. Free keys are not issued on request. |
| **agent** | **200 scans/day per tool, 2,000 tool calls/day in total, 5 concurrent** | Limits for agent keys already in use | Not issued on request |
| developer | 500 scans/day per tool, 5,000 tool calls/day in total, 10 concurrent | OAuth + Developer plan | [Request Developer access](https://www.blackveilsecurity.com/contact?service=mcp-developer) |
| enterprise | 10,000 scans/day per tool, 50,000 tool calls/day in total, 25 concurrent | OAuth + Enterprise plan | [Discuss Enterprise](https://www.blackveilsecurity.com/contact?service=mcp-enterprise) |

#### How multi-domain scans count

A call that scans several domains counts as one request for each domain, on both the per-tool limit and the daily total:

| Tool | Counts as |
|---|---|
| `batch_scan`, `batch_scan_start` | The number of domains listed (1 to 10) |
| `compare_domains` | The number of domains listed (2 to 5) |
| `prioritize_portfolio_leads` | The number of `domains` listed (1 to 10), or 10 for a `brand` call |

- Every entry in the list counts, including a repeated or invalid name.
- A call is counted in full or refused. If fewer requests are left than the call needs, it gets HTTP 429, nothing is scanned and nothing is used up. The message says how many are left, so you can send a shorter list.
- Repeating `batch_scan_start` with the same `idempotency_key` counts again, although it returns the existing job without scanning. Use `batch_scan_status` to poll; it counts as one.
- `brand_audit_batch_start` counts as one call here. Its targets are charged to the separate monthly brand audit budget.

Free hosted usage keeps core DNS and email checks open for trial traffic, while private-probe tools have per-tool unauthenticated limits: `check_authoritative_dns_infra`, `check_subdomain_takeover`, and `check_root_server_set` at 25/day. `check_fast_flux`, `check_lookalikes` and `check_shadow_domains` are paid-only (developer tier or higher): an unauthenticated call gets HTTP 401 with a `WWW-Authenticate` challenge pointing at the OAuth protected-resource metadata (Claude shows its Connect card), while a caller with a free or agent key gets an HTTP 403 upgrade-required response (`-32003`). Self-hosts without OAuth enabled keep the 403 for unauthenticated callers. The full brand-discovery surface — `discover_brand_domains` and the async `brand_audit_*` tools — requires an authenticated paid tier; their status and report pollers (`brand_audit_status`, `brand_audit_get_report`, `discover_brand_domains_status`, `discover_brand_domains_findings`) have no unauthenticated allowance: without a key the hosted server answers HTTP 401 with the same `WWW-Authenticate` challenge (`-32001`), and self-hosts without OAuth answer HTTP 403.

BlackVeil does not currently issue free or agent keys on request. Without a paid plan, connect without a key.

In the client examples on this page, `BV_API_KEY` is only the name of a variable on your machine that holds your own key. The Worker secret with the same name is the operator's owner credential: it grants owner access, so never hand it out as a key for other people or jobs.

- Treat any API key like a password.
- Do not commit keys to version control. Use environment variables or secret managers.

| Tier | Authentication | Plan/Payment | TTL | Use |
|---|---|---|---|---|
| **developer** (OAuth) | Stripe subscription | [Request Developer access](https://www.blackveilsecurity.com/contact?service=mcp-developer) ($39/mo, provisioned by BlackVeil) | 1 hour (JWT) | Individual developers |
| **enterprise** (OAuth) | Sales-led subscription | [Discuss Enterprise](https://www.blackveilsecurity.com/contact?service=mcp-enterprise) | 1 hour (JWT) | Organizations |

If your connector asks you to sign in, use the account linked to your MCP workspace. Creating an account does not grant access to protected tools. If you already have access, open the correct workspace in the [BlackVeil dashboard](https://www.blackveilsecurity.com/dashboard), then return to your connector and try again.

| Client | Recommended Auth Method | Notes |
|--------|-------------------------|-------|
| Claude Mobile | Hosted connector OAuth | Customer OAuth is enabled on the hosted endpoint |
| Claude Code | HTTP headers in `.mcp.json` | Reference `${BV_API_KEY}` |
| Codex CLI | `--bearer-token-env-var BV_API_KEY` | Provide the name only |
| VS Code / Copilot | `headers` field | Environment variable for native Copilot, secret prompt for editor-managed Local sessions |
| Grok Build (Cursor) | `headers` field | Reference `${env:BV_API_KEY}` in the Agents Window |
| Devin Desktop (Windsurf) | Devin Local HTTP configuration | Use the authentication options for your client version |
| Claude Desktop | Custom connector with OAuth or API key | Select Bearer in the secret field for a static key |
| curl / scripts | `-H "Authorization: Bearer ..."` | Standard HTTP header |

### OAuth 2.1

OAuth is enabled on the hosted production endpoint for the customer-consent flow. Self-hosted operators must set `ENABLE_OAUTH=true` to expose OAuth routes. The legacy owner-key consent page is separately gated by `ENABLE_OWNER_OAUTH=true` and remains disabled in production.

When enabled, the server implements RFC 6749 authorization-code grant with PKCE (S256 only), RFC 7591 dynamic client registration, and RFC 8414 / RFC 9728 discovery. Tokens are HS256 JWTs with a 1-hour TTL. Paid-plan OAuth tokens carry `developer` or `enterprise` tier claims from a validated bv-web/Stripe entitlement; `agent`, `owner`, and `partner` are reserved for static keys and admin flows.

**Discovery endpoints** (no auth; available on hosted production and on self-hosted deployments with `ENABLE_OAUTH=true`):

- `GET /.well-known/oauth-authorization-server` — RFC 8414 authorization server metadata (issuer, `/oauth/authorize`, `/oauth/token`, `/oauth/register`, supported grants + PKCE methods).
- `GET /.well-known/oauth-protected-resource` — RFC 9728 metadata pointing at `/mcp` as the protected resource.

**Flow** (performed by the MCP client, not the user directly):

1. `POST /oauth/register` with `{ "redirect_uris": [<client redirect>] }` → receive `client_id`. Clients are public (`token_endpoint_auth_method: none`); no `client_secret` is issued, and PKCE is the proof of possession.
2. `GET /oauth/authorize` with `client_id`, `redirect_uri`, `response_type=code`, `code_challenge`, `code_challenge_method=S256`, `state` → customer OAuth delegates to bv-web for account/Stripe entitlement checks; owner-key consent is only rendered when `ENABLE_OWNER_OAUTH=true`.
3. `POST /oauth/token` with `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier` → receive `access_token` (JWT).
4. Call `/mcp` with `Authorization: Bearer <access_token>`.

Sign-ins do not renew by default. When the operator sets `ENABLE_KEPT_SIGN_IN=true`, and the bv-web side is on too, a workspace owner can choose to keep a Claude sign-in for 30 days. The token response then carries a `refresh_token`. Exchange it with `grant_type=refresh_token`, `refresh_token` and `client_id` for a new one-hour token and a new `refresh_token`. Each one works once: using a spent one ends the sign-in. Every renewal checks the person, their role and the plan again.

**Claude Team and Enterprise admins**: your organization can connect this server through your identity provider (Enterprise Managed Auth, `jwt-bearer` grant) so members never see a sign-in window. Dashboard setup, values to enter in Okta and Claude, and troubleshooting: [enterprise-managed-auth.md](enterprise-managed-auth.md).

#### Recovering legacy Brand Audit ownership after OAuth rotation

Brand Audit rows created before stable OAuth principals shipped were keyed to a
short hash of the raw access token. If a retained older token owns one of those
rows, send the current valid token in `Authorization` and the historical token
in `X-BV-Legacy-Owner-Token: Bearer <historical_access_token>` on one
owner-scoped Brand Audit request. The server accepts the historical token only
as migration evidence: it verifies the old signature, issuer, audience,
subject, and owner/tenant namespace against the already-authenticated current
principal, then atomically moves that exact legacy owner hash. The expired token
cannot authenticate by itself. Repeat once per retained historical token, then
remove the migration header. Perform this recovery before rotating
`OAUTH_SIGNING_SECRET`, because tokens signed by a retired key cannot prove an
owner alias after that key is removed.

**Constraints:**

- PKCE is mandatory. `plain` is rejected at the schema layer — only `S256`.
- `OWNER_ALLOW_IPS` is enforced at the consent step for owner-tier JWT issuance. A stolen owner key from a non-allowlisted IP cannot mint an owner JWT.
- bv-web OAuth entitlement responses are schema-validated before code issuance and cannot grant `owner` or `partner` tiers.
- JWT revocation is by JTI. Replacing `OAUTH_SIGNING_SECRET` outright invalidates every outstanding JWT at next verify; set the optional `OAUTH_SIGNING_SECRET_PREVIOUS` to the retired value first to keep outstanding tokens valid until they expire (see the operator runbook, section 8).

**Reference client** (probes, rotation, and rollback runbook): [`scripts/oauth/README.md`](../scripts/oauth/README.md) and [`scripts/oauth/prod-probe.py`](../scripts/oauth/prod-probe.py).

**OAuth Tier Resolution**: the OAuth issuer resolves the customer's plan to a tier through a bv-web entitlement lookup before issuing a code; the response is schema-validated and cannot grant `owner` or `partner`.

### Troubleshooting Client-Specific Behavior

If you are a developer troubleshooting how different MCP clients handle authentication, session lifecycles, or message formats, use the included chaos test:

```bash
python3 scripts/chaos/chaos-test-clients.py
```

This probe covers nine client profiles across session management, auth precedence, format negotiation, and transport edge cases. It requires an owner credential in `BV_API_KEY` and proves owner tier with a bounded tool call before running any suite. Missing credentials, transport failures, and lower tiers stop the run; there is no anonymous fallback.

Default mode is acceptance: failures exit 1, and empty or quota-skipped coverage exits 2. `--diagnostic` allows partial coverage for investigation and labels it incomplete; it is not acceptance evidence. The client probe includes a concurrent burst and should only run with explicit authorization for the target. For bounded read-only release checks, use `chaos-fix-regression.py`. See [chaos harness validation](chaos-harness-validation.md) for the plan, exit semantics, and offline CI tests.

## Provider Detection Configuration

Optional runtime variable:

- `PROVIDER_SIGNATURES_URL`: HTTPS URL returning provider signature JSON for managed provider detection.
- `PROVIDER_SIGNATURES_SHA256`: Required pinned SHA-256 digest for the exact JSON payload returned by `PROVIDER_SIGNATURES_URL`.
- `PROVIDER_SIGNATURES_ALLOWED_HOSTS`: Optional comma-separated hostname allowlist for runtime signature fetches.

If unset or unavailable, the server falls back to stale cache (if present) and then built-in signatures.

If `PROVIDER_SIGNATURES_URL` is set without a matching `PROVIDER_SIGNATURES_SHA256`, runtime signatures are rejected and the server falls back to stale or built-in signatures.

## Response Metadata Notes

Provider-related findings can include structured metadata in addition to human-readable detail text. Clients should tolerate and preserve metadata fields such as:

- `detectionType`
- `providers`
- `providerConfidence`
- `signatureSource`
- `signatureVersion`
- `signatureFetchedAt`

## Provider Signatures JSON Format

When using `PROVIDER_SIGNATURES_URL`, the endpoint should return JSON with this shape:

- `version` (optional string)
- `inbound` (optional array of providers)
- `outbound` (optional array of providers)

Provider object shape:

- `name` (required string)
- `domains` (required string array)
- `selectorHints` (optional string array; used for DKIM-assisted outbound inference)

Example payload:

```json
{
  "version": "2026-03-04",
  "inbound": [
    {
      "name": "Google Workspace",
      "domains": ["google.com", "googlemail.com"],
      "selectorHints": ["google"]
    },
    {
      "name": "Microsoft 365",
      "domains": ["outlook.com", "protection.outlook.com"],
      "selectorHints": ["selector1", "selector2"]
    }
  ],
  "outbound": [
    {
      "name": "Mailgun",
      "domains": ["mailgun.org"],
      "selectorHints": ["mailgun"]
    }
  ]
}
```

## Server Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/mcp` | JSON-RPC 2.0 MCP requests |
| GET | `/mcp` | SSE stream (server-to-client notifications) |
| GET | `/mcp/sse` | Legacy HTTP+SSE bootstrap stream |
| POST | `/mcp/messages` | Legacy HTTP+SSE client messages |
| DELETE | `/mcp` | Session termination |
| GET | `/health` | Health check |
| GET | `/badge/:domain` | SVG grade badge |
| GET | `/reports/:auditId/:target` | Brand Audit report |
| GET | `/.well-known/oauth-authorization-server` | OAuth 2.1 authorization server metadata (RFC 8414) |
| GET | `/.well-known/oauth-protected-resource` | OAuth 2.1 protected resource metadata (RFC 9728) |
| POST | `/oauth/register` | Dynamic client registration (RFC 7591) |
| GET / POST | `/oauth/authorize` | Authorization endpoint (consent + code issuance) |
| POST | `/oauth/token` | Token endpoint (authorization code grant with PKCE) |
| POST | `/register` | Root alias of `/oauth/register` (for connectors that skip OAuth discovery) |
| GET / POST | `/authorize` | Root alias of `/oauth/authorize` |
| POST | `/token` | Root alias of `/oauth/token` |

On the hosted endpoint, OAuth routes serve the customer flow. On self-hosted deployments, OAuth endpoints return `404` unless the operator sets `ENABLE_OAUTH=true`. The owner API-key consent UI remains disabled unless `ENABLE_OWNER_OAUTH=true`.

## What the hosted server logs about you

Requests to the hosted endpoint (`dns-mcp.blackveilsecurity.com`) generate operational telemetry:

- **Analytics Engine events (aggregate metrics):** tool name, country, client type, auth tier, and a short non-cryptographic fingerprint of the scanned domain. That fingerprint is a plain FNV-1a hash used for grouping; the code itself notes it is **not a privacy control**, because anyone holding a list of candidate domains can recompute it.
- **Operator access log.** When a log sink is configured, calls with a domain can generate a row for each distinct domain. Calls without domains and early authentication refusals bypass this table. Fields include the tool name, **the scanned domain in plaintext**, country, client type, response time, whether the call was rate-limited, a lossy hash of your IP, a masked IP (for an IPv4 address the last octet is replaced, e.g. `203.0.113.xxx`), and, for authenticated callers, a truncated SHA-256 hash of your credential (the first 16 hex characters). For a call that passes a list of domains, each distinct domain is recorded on its own row (at most ten per call), all carrying the same credential hash and request details. Raw IPs are not stored in this table at the default (`coarse`) telemetry level.
- **Rate-limit counters (unauthenticated callers):** the per-IP rate and quota counters use your client IP (for IPv6, its /64 network prefix) in the counter key, held in short-lived KV entries (or in the optional quota coordinator's storage when that is enabled). Entries expire when their window ends: up to an hour for the per-minute and per-hour counters, and up to 24 hours for daily counters. This is the one place a raw IP appears at the default telemetry level.
- **Plan for linkage:** if you authenticate with a single credential and scan many target domains, assume the operator can see that credential's list of targets (and the times you scanned them) for the whole retention window below. Use separate credentials, or do not use the hosted endpoint, where that linkage matters to you.
- **Operator-elevated levels** (`standard`/`full`, not the public default) additionally capture region/city, user agent, encrypted IP evidence, and — at `full` — a PTR (reverse-DNS) lookup of the calling IP. PTR lookups are resolved via DNS-over-HTTPS and may fall back to Google Public DNS, so at that level the calling IP is disclosed to the DoH resolver.
- **Retention:** access-log rows are purged on a rolling window (90 days by default, operator-configurable 1–365). An operator can optionally archive the non-PII columns of expiring rows (this includes the scanned domain and the credential hash) to object storage instead of deleting them outright; that archive is off by default and its lifetime is set by the operator's bucket configuration, not by this code. The Analytics Engine metrics follow the platform's own retention.
- **Erasure/export:** to request the data held for your API key or IP, or its deletion, contact the operator. An operator-side erase path deletes access-log rows by credential hash and/or IP hash. It covers the access-log table only, not the rate-limit counters (which expire on their own) or any optional archive. Response times and outcomes for such requests are set by the commercial agreement or the operator's policy, not by this repository.

Self-hosted (BUSL-1.1) deployments control all of this via `ANALYTICS_PII_LEVEL` and `ANALYTICS_RETENTION_DAYS`.

## Production Key Registration (Operators)

Hosted customers can skip this section. If you operate your own Worker with a static owner key, register `BV_API_KEY` using the [operator’s secret rotation procedure](operator-runbook.md#8-secret-rotation-quick-reference). Follow your deployment and rollback process before switching traffic.

After rotation, check the target endpoint and the effective tier using `get_access_context`. A `401` can indicate an unregistered or outdated credential. Keep the key out of URLs, logs and support requests.
