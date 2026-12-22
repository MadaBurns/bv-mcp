# Troubleshooting

Operational runbook for common MCP integration and request failures.

## 0. MCP Client Configuration (Claude Desktop, VS Code, Cursor)

### Claude Desktop Not Discovering Tools

**1. Check the active chat**

Open [BlackVeil DNS Security](https://claude.ai/directory/blackveil-dns). Choose **Connect** or **Install** if needed and review permissions. Open a new chat, choose **+ → Connectors** and enable BlackVeil. An owner may need to enable it for your workspace. For a custom connector or a different authentication method, use the [hosted setup guide](client-setup.md#claude-desktop).

Ask for a specific action. Replace `example.com` with a domain you are authorised to check.

> Use BlackVeil’s check_dmarc on example.com. Show the published policy or explain why the lookup was inconclusive.

A tool list confirms discovery. Check for a tool call and its result before relying on the answer. Steps 2 and 3 apply only to a local Desktop configuration.

**2. If using the config file fallback, verify it exists and is valid**

Use **Settings → Developer → Edit Config** to find the active file. The [default paths](https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers) are

- **macOS** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux** `~/.config/Claude/claude_desktop_config.json`
- **Windows** `%APPDATA%\Claude\claude_desktop_config.json`

Fallback config (native stdio — no bridge required):

**macOS / Linux:**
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

**Common mistakes:**
- ❌ Using `mcpServer` (singular) instead of `mcpServers` (plural)
- ❌ Using bare `npx` when Claude Desktop cannot resolve it from the GUI app environment (macOS)
- ❌ Using the full `C:\Program Files\nodejs\npx.cmd` path on Windows — the space breaks `cmd.exe` (see [§3](#3-windows-cprogram-is-not-recognized)). If bare `npx` also fails, use a wrapper `.bat` file (Option C in §3)
- ❌ Omitting `-y` and getting stuck on the first `npx` install prompt
- ❌ Invalid JSON syntax (trailing commas, missing quotes)

On macOS and Linux, run `command -v npx` and replace the example Homebrew path with the absolute path on your machine.

If the client reports that `blackveil-dns` is "taking longer than expected to connect", prefer the hosted HTTP connector first. A cold `npx --package blackveil-dns blackveil-dns-mcp` launch can spend tens of seconds resolving and installing the package before the MCP server starts, even when the hosted endpoint is healthy.

**3. Restart Claude Desktop completely**

After adding/editing the config:
1. Quit Claude Desktop completely (not just close the window)
2. Relaunch Claude Desktop
3. The server should connect automatically on startup

**4. Use explicit phrasing**

Ask for the tool by name. Replace `example.com` with a domain you are authorised to check.

> Use the BlackVeil scan_domain tool to scan example.com. Which checks completed and which need another attempt?

**5. Verify server connectivity**

Test that the server is responding:
```bash
curl https://dns-mcp.blackveilsecurity.com/health
```

Should return JSON containing `"status":"ok"` (plus `service` and `timestamp`).

Next, [verify the session and tool list](#2-minimal-mcp-request). A successful health response alone cannot confirm that the session can call BlackVeil.

For `401 Unauthorized`, check the configured account and sign in again or replace an invalid credential. Hosted production rejects `?api_key=` URL credentials. Use OAuth or an `Authorization: Bearer` header for static-key access. Verify the effective tier with `get_access_context` before continuing.

**6. If tools still don't connect, check Claude Desktop logs**

Look for MCP connection errors in `~/Library/Logs/Claude/` on macOS or `~/.config/Claude/logs` on Linux. Remove credentials and personal details before sharing diagnostics.

### Claude Code Not Auto-Routing Scan Prompts

If Claude Code is connected but prompts like `scan example.com` do not route to this MCP server automatically:

**1. Verify the server is registered** with `claude mcp list`. If it is missing, add it as in
[client-setup.md](client-setup.md) (`claude mcp add --transport http blackveil-dns https://dns-mcp.blackveilsecurity.com/mcp`,
or a `.mcp.json` entry with `"type": "http"`).

**2. Check it connected** with `/mcp` inside Claude Code. A server that failed to connect contributes no tools to route to.

**3. Name the server or tool in the prompt** (for example `use blackveil-dns to scan example.com`) if the model still picks
another tool.

**4. Start a new Claude Code session**

Claude Code may cache mappings per session. Restarting/reopening a session forces mapping reload.

**5. Use explicit phrasing as fallback**

- `Use scan_domain to scan example.com`
- `Run check_dmarc for example.com`

### VS Code / GitHub Copilot Configuration

Check which session is active. Native Copilot uses `mcpServers` in Copilot Global or the configured workspace-root file. Editor-managed Local sessions use `servers` in `.vscode/mcp.json`. Follow the [VS Code setup guide](client-setup.md#vs-code--github-copilot) for your session and verify a tool call.

### Cursor Configuration

Add to `.cursor/mcp.json` in your workspace root:

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "url": "https://dns-mcp.blackveilsecurity.com/mcp"
    }
  }
}
```

Restart the editor after adding the configuration. See [Grok Build (Cursor)](client-setup.md#cursor) for per-user configuration and authentication.

## 1. Health Check

```bash
curl https://dns-mcp.blackveilsecurity.com/health
```

## 2. Minimal MCP Request

To check discovery without scanning anything, use this [initialization sequence](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) in a private terminal. The example uses a client that supports protocol `2025-11-25`. For a protected connection, supply the same credential on **every** request through your HTTP client's secure header settings. Keep credentials and session IDs out of shared logs.

```bash
endpoint='https://dns-mcp.blackveilsecurity.com/mcp'
curl -isS "$endpoint" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"setup-check","version":"1"}}}'
```

Check for HTTP 200 and a successful JSON-RPC result. If the response is `text/event-stream`, read the JSON after `data:` in the event with the matching request ID. The same applies to the tool list below. Copy the response header `Mcp-Session-Id` into `session` below and set `protocol` to the negotiated `result.protocolVersion`. Stop if the ID is missing or the version is unsupported. Run the following in the same terminal.

```bash
session='<returned session ID>'
protocol='2025-11-25'
curl -isS "$endpoint" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H "Mcp-Session-Id: $session" -H "MCP-Protocol-Version: $protocol" \
  --data '{"jsonrpc":"2.0","method":"notifications/initialized"}'
```

After the server accepts the notification with HTTP 202, request the tools.

```bash
curl -isS "$endpoint" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H "Mcp-Session-Id: $session" -H "MCP-Protocol-Version: $protocol" \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
unset session protocol endpoint
```

Look for `scan_domain` and `check_dmarc` in `result.tools`. A JSON-RPC error is a failed check even if the HTTP status is 200. Return to the [client setup guide](client-setup.md) to verify an actual tool call.

## 3. Windows: `'C:\Program' is not recognized`

If the MCP client log shows:

```
'C:\Program' is not recognized as an internal or external command,
operable program or batch file.
```

This means `cmd.exe /C` is splitting the `npx.cmd` path at the space in `C:\Program Files`. The fix depends on your client:

**Option A — Use `npx` directly as the command (preferred)**

Most MCP clients resolve `npx` from `PATH` automatically:

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "command": "npx",
      "args": [
        "-y", "--package", "blackveil-dns", "blackveil-dns-mcp"
      ]
    }
  }
}
```

**Option B — Quote the full path**

If you must specify the full path, wrap it in escaped quotes:

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "command": "cmd",
      "args": [
        "/C",
        "\"C:\\Program Files\\nodejs\\npx.cmd\"",
        "-y", "--package", "blackveil-dns", "blackveil-dns-mcp"
      ]
    }
  }
}
```

**Option C — Create an `npx` wrapper script**

If bare `npx` still fails (some Windows environments don't resolve it from `PATH` inside `cmd.exe /C`), create a one-line wrapper:

1. Create `C:\scripts\npx-wrapper.bat` with this content:

```bat
@echo off
"C:\Program Files\nodejs\npx.cmd" %*
```

2. Reference the wrapper in your config:

```json
{
  "mcpServers": {
    "blackveil-dns": {
      "command": "C:\\scripts\\npx-wrapper.bat",
      "args": [
        "-y", "--package", "blackveil-dns", "blackveil-dns-mcp"
      ]
    }
  }
}
```

The wrapper quotes the path internally, so `cmd.exe` never sees the space in `Program Files`. You can place the `.bat` file anywhere — just avoid paths with spaces.

**Option D — Use native HTTP transport (no bridge process)**

Configure native HTTP in [VS Code](client-setup.md#vs-code--github-copilot), [Grok Build (Cursor)](client-setup.md#cursor) or [Claude](client-setup.md#claude-desktop). The clients use different configuration formats.

## 4. Common Errors

- `401 Unauthorized`: Missing or invalid bearer token while auth is enabled.
- `MCP server 'blackveil-dns' is taking longer than expected to connect`: Usually a local bridge/startup issue, not a hosted endpoint outage. Prefer native HTTP (`https://dns-mcp.blackveilsecurity.com/mcp`) where supported; if using stdio with `npx`, include `-y`, wait for the first cold install, or preinstall the package globally.
- `Bad Request: missing session`: Auth is accepted, but no `Mcp-Session-Id` was sent for a stateful method. Call `initialize` first, then include the returned session ID header on follow-up MCP calls.
- `Not Found: session expired or terminated`: Session TTL (2 hours) exceeded. Most MCP clients auto-reinitialize on 404; `mcp-remote` does not — restart Claude Desktop to force a new session.
- `429 Too Many Requests`: Rate-limited (`50/min`, `300/hr` per IP for unauthenticated `tools/call`; an IPv6 /64 network counts as one IP). The `GET /mcp` SSE stream is not counted against those limits but has its own control-plane limit (`60/min`, `600/hr` per IP).
- `405 Method Not Allowed` on `GET /mcp` (with an `Allow: GET, POST` header): the request reached the SSE endpoint but its `Accept` header cannot receive an event stream, so there is nothing to open. Per the MCP Streamable HTTP spec a `GET` to the MCP endpoint either opens an SSE stream or returns `405`; well-behaved clients treat the `405` as "no stream here" and fall back to `POST /mcp` for JSON-RPC. To open the stream, send `Accept: text/event-stream` (a wildcard `Accept: */*` or `text/*` is also accepted). JSON-RPC requests are unaffected — they use `POST /mcp` with `Accept: application/json, text/event-stream`.
- `Domain validation failed: IP addresses are not allowed` on `tools/call` with IP-like domain input: input validation rejected an IP literal form. Use a real DNS domain name (for example `example.com`) instead of values like `127.1`, `0177.0.0.1`, `192.0.2.53`, or `0xc0.0x00.0x02.0x35`.
- `-32601 Method not found: prompts/list`: The current hosted server implements `prompts/list` and `prompts/get`. If you see this, verify the endpoint URL and confirm the client is not pinned to an old local package or stale deployment.
- `check_spf` finding **“SPF check timed out”** or **“SPF check error”** (`checkStatus: 'timeout' | 'error'` — **not** `missingControl`; a direct `check_spf` call additionally tags the finding `errorKind: 'dns_error'`): the top-level DNS lookup for the domain failed before SPF could be read. This is not an MCP error — the tool returns a structured result with `passed: false` and `score: 0`. Inside `scan_domain` a `checkStatus`-tagged category is *excluded* from the score as inconclusive (shown `n/a`, remaining categories renormalised) rather than counted as a failure. Retry once with `force_refresh: true`; if it persists, the authoritative DNS for the zone is unreachable.
- `check_authoritative_dns_infra` finding **“Authoritative DNS infra probe not configured”** or `check_root_server_set` finding **“Official root hints embedded”** with `partial: true`: `BV_INFRA_PROBE` is not bound in this deployment. Worker-only mode returns structured partial evidence and marks every live-probe capability (direct DNS-over-TCP/53 reachability and authoritative behavior, zone-transfer refusal, CHAOS disclosure, and the root-server-set comparison) inconclusive. Provision the infra probe worker and `BV_INFRA_PROBE` service binding to run the live checks.
- `check_authoritative_dns_infra` or `check_root_server_set` finding **“… checks inconclusive”** with `metadata.probeErrors` naming `raw_dns_probe_no_contact` / `raw_dns_probe_no_authoritative_answer` / `root_server_set_probe_no_contact` / `root_server_set_probe_no_authoritative_answer` (`checkStatus: 'error'`, `score: 0`, `partial: true`, no `metadata.unprovisioned`): `BV_INFRA_PROBE` is bound and its live DNS-over-TCP/53 lane ran, but no query reached an authoritative nameserver — or, for the root-server-set lane, a sampled root server. This is a transient, environmental state (TCP/53 interception by a middlebox on the probe's network path, a lame delegation, or egress filtering), not a provisioning state: retry, or call again with `force_refresh: true`. If `metadata.probeErrors` instead names `live_raw_dns_probe_not_configured` / `live_root_server_set_probe_not_configured` with `metadata.unprovisioned: true`, that is the legacy provisioning state — the bound `bv-infra-probe` sidecar predates the live DNS-over-TCP/53 lanes and needs redeploying to the current version; retrying returns the same result.
- `check_ssl` shows **“Served certificate — Not assessed”** (`metadata.servedCertificate.status: "not_assessed"`): the certificate the host serves on port 443 could not be read, and `reason` says why. This never affects the score. `probe_not_configured` means `BV_INFRA_PROBE` is not bound in this deployment; `probe_unavailable` means it is bound but did not answer usefully, most often because the `bv-infra-probe` sidecar predates this lane and needs redeploying. `runtime_blocked_address` means the host sits on a network the probe's runtime cannot open a direct connection to. `tls12_refused` means the server only negotiates TLS 1.3, where the certificate is encrypted in transit and cannot be read without completing the handshake. The remaining reasons (`no_public_address`, `connect_failed`, `timeout`, `handshake_unreadable`, `certificate_unparseable`) describe the host itself; retry with `force_refresh: true`. The logged certificate in `metadata.certificate` is reported independently.
- `check_http_security` finding **“HTTP security check timed out”** (`checkStatus: 'timeout'`, `inconclusive: true`, `errorKind: 'timeout'` — **not** `missingControl`, which #662 removed from this path: the fetch was aborted before any header was read, so nothing was measured): the total 10s budget (dual-fetch + WAF body + package probe) was exhausted. The host was unreachable or extremely slow. The scan still completes — the `checkStatus: 'timeout'` marker excludes the category from the score as inconclusive (remaining categories renormalised) rather than blocking other checks.
- `batch_scan` item with `error: 'batch_budget_exceeded'`: the 25-second wall-clock budget for the entire batch was exhausted before this domain could be scanned. Slow domains earlier in the batch (or a domain that itself hits `scan_domain`'s 15s ceiling) consume the budget. Split the batch into smaller groups, or call `scan_domain` per-domain in parallel to keep items independent.

## 5. Debugging Checklist

- Confirm endpoint URL is correct.
- Confirm auth mode (`open` vs bearer) matches configuration.
- Verify request body is valid JSON-RPC 2.0.
- Verify `domain` is a valid public DNS domain name (not an IPv4 literal in standard or alternate numeric notation).
- Inspect Wrangler/Worker logs for request ID and tool error details.

## 6. Local Development Checks

```bash
npm run typecheck
npm test
npx wrangler dev
```

## 7. Investigating `scan_domain` Slowness (Claude Desktop)

Perceived latency in Claude Desktop is often a combination of MCP handshake overhead and tool execution time.

Typical contributors:

- `initialize` round-trip
- `tools/list` round-trip
- `tools/call` execution (`scan_domain`)

Use the [session sequence](#2-minimal-mcp-request) above. Add `-w 'elapsed=%{time_total}s\n'` to each curl request to measure the handshake and discovery separately. Verify each response before comparing times.

For an end-to-end test, ask your client to run `scan_domain` on a domain you are authorised to assess. Record the client wait and the tool duration separately if available. Repeat in the same session within your allowance. Record whether the response itself indicates a cached result. A faster repeat alone cannot establish a cache hit.
