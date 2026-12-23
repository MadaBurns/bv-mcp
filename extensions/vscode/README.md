# BlackVeil DNS — MCP Security Scanner

**83 DNS & email security tools** for GitHub Copilot Chat. Scanning and the free tools need no API key, and some tools need a paid plan. Just ask Copilot to scan any domain.

![BlackVeil DNS](https://raw.githubusercontent.com/MadaBurns/bv-mcp/main/assets/bv-logo-full.png)

## Quick Start

1. Install this extension
2. Open GitHub Copilot Chat (`Ctrl+Shift+I` / `Cmd+Shift+I`)
3. Ask: **"scan example.com"**

That's it. 83 tools are available: scanning and the free tools work straight away with no key, and some tools need a paid plan (marked † below).

## What You Get

- **19 scoring categories** — SPF, DMARC, DKIM, DNSSEC, SSL/TLS, MTA-STS, NS, CAA, MX, BIMI, TLS-RPT, subdomain takeover, HTTP security headers, DANE, SVCB/HTTPS, DANE-HTTPS, subdomailing, reverse DNS (PTR/FCrDNS), and DNSKEY strength, plus standalone tools for lookalike and shadow domains, TXT hygiene, MX reputation, SRV and zone hygiene
- **Maturity staging** — Stage 0–4 classification (Unprotected → Hardened)
- **Trust surface analysis** — detects shared SaaS platforms and cross-references DMARC enforcement
- **Guided remediation** — provider-aware fix plans, record generators, fix validation
- **Supply chain mapping** — full third-party dependency graph from DNS signals
- **Attack path simulation** — enumerated spoofing, takeover, and hijack paths
- **Compliance mapping** — NIST 800-177, PCI DSS 4.0, SOC 2, CIS Controls

## Tools (83)

The extension exposes the hosted MCP `tools/list` surface: 83 tools, including 34 `check_*` tools. The table below groups the most common workflows; Copilot can call every registered tool returned by the server. † requires a paid plan.

| Email Auth | Infrastructure | Brand & Threats | Intelligence |
|---|---|---|---|
| `check_spf` | `check_dnssec` | `check_bimi` | `get_benchmark` |
| `check_dmarc` | `check_ns` | `check_tlsrpt` | `get_provider_insights` |
| `check_dkim` | `check_caa` | `check_lookalikes` † | `assess_spoofability` |
| `check_mta_sts` | `check_ssl` | `check_shadow_domains` † | `map_supply_chain` † |
| `check_mx` | `check_http_security` | | `resolve_spf_chain` |
| `check_mx_reputation` | `check_dane` | **DNS Hygiene** | `discover_subdomains` † |
| `check_subdomailing` | `check_dane_https` | `check_txt_hygiene` | `map_compliance` |
| | `check_svcb_https` | | `simulate_attack_paths` † |
| **Meta** | `check_srv` | **Remediation** | `analyze_drift` |
| `scan_domain` | `check_zone_hygiene` | `generate` (artifact=fix_plan, | `check_resolver_consistency` |
| `batch_scan` † | | spf_record, dmarc_record, | |
| `compare_domains` † | | dkim_config, mta_sts_policy, | |
| `compare_baseline` | | rollout_plan) | |
| `explain_finding` | | `validate_fix` | |

## Example Prompts

Use these with a domain you own or have permission to assess.

**Free tier**

- `scan example.com` — full security scan with maturity staging
- `check the SPF record for example.com` — individual check
- `generate a DMARC record for example.com` — ready-to-publish DNS records
- `map compliance for example.com` — NIST/PCI/SOC2/CIS mapping

**Paid plans**

- `compare example.com vs example.org` — head-to-head comparison (`compare_domains`)
- `simulate attack paths for example.com` — threat modeling from DNS posture (`simulate_attack_paths`)

## Configuration

### Free Tier (default)

No API key needed. Without a key: 25 scans/day per IP, at most 12 distinct domains a day, and 50 requests a minute per IP; other checks have tool-specific daily limits. BlackVeil does not currently issue free keys on request. Tools marked † require a Developer or Enterprise plan.

### With API Key

Use this only if you already hold a key. For a paid plan, [request Developer access](https://www.blackveilsecurity.com/contact?service=mcp-developer) or [discuss Enterprise](https://www.blackveilsecurity.com/contact?service=mcp-enterprise).

Add to your VS Code settings or `.vscode/mcp.json`:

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

## Requirements

- VS Code 1.99+ with GitHub Copilot Chat
- Internet connection (checks run via hosted Cloudflare Worker)

## Privacy

All checks are **read-only** — they never modify a target. Assess only domains you own or have explicit permission to test. Most are passive lookups of public DNS records via Cloudflare DNS-over-HTTPS; `check_authoritative_dns_infra`, `check_root_server_set` and `check_ns` query authoritative and root nameservers directly over TCP/53, and for authenticated callers `check_authoritative_dns_infra` also tests whether a domain's nameservers refuse a zone transfer (no zone data is retrieved). Most results are cached briefly: 5 minutes by default, up to an hour for some slower lookups such as `check_lookalikes`, and up to six hours for `discover_subdomains`. `force_refresh` bypasses the cache and is limited per day on the free tier. The hosted service keeps an access log (90 days by default); see the [privacy policy](https://www.blackveilsecurity.com/privacy).

## Links

- [GitHub](https://github.com/MadaBurns/bv-mcp)
- [Documentation](https://github.com/MadaBurns/bv-mcp/blob/main/docs/client-setup.md)
- [Scoring Model](https://github.com/MadaBurns/bv-mcp/blob/main/docs/scoring.md)
- [Troubleshooting](https://github.com/MadaBurns/bv-mcp/blob/main/docs/troubleshooting.md)

## License

Business Source License 1.1 (converts to MIT on 2030-03-17). See [LICENSE](https://github.com/MadaBurns/bv-mcp/blob/main/LICENSE).
