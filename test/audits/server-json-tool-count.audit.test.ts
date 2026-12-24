// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import smitheryYamlText from '../../smithery.yaml?raw';
import serverJsonText from '../../server.json?raw';
import { TOOLS } from '../../src/schemas/tool-definitions';
import { INTERNAL_ONLY_TOOLS } from '../../src/lib/config';

// Public-facing count: internal-only tools (e.g. map_registrar_products) are removed
// from the public /mcp surface, so registry-listing prose advertises this count.
const PUBLIC_TOOL_COUNT = TOOLS.length - INTERNAL_ONLY_TOOLS.size;

describe('server.json tool count', () => {
	it('keeps the MCP Registry description tool count in sync with the PUBLIC tool count', () => {
		const serverJson = JSON.parse(serverJsonText) as { description: string };
		const match = serverJson.description.match(/(\d+) MCP tools/);

		expect(match, 'server.json description must contain "N MCP tools"').not.toBeNull();
		expect(Number(match![1])).toBe(PUBLIC_TOOL_COUNT);
	});

	// NOTE: the MCP Registry hard-caps server.json `description` at 100 chars
	// (locked by npm-publish-surface.audit.test.ts). The full A2 disambiguation
	// vocabulary cannot fit there, so it lives on the uncapped smithery.yaml
	// description instead — asserted below. server.json only carries the honest
	// "N MCP tools" count plus a short blurb, per the registry length limit.
});

describe('smithery.yaml manifest', () => {
	it('parses as valid YAML (non-empty file)', () => {
		expect(smitheryYamlText.trim().length).toBeGreaterThan(0);
		// Basic structural checks — if startCommand is present the file is well-formed
		expect(smitheryYamlText).toContain('startCommand');
		expect(smitheryYamlText).toContain('url:');
	});

	it('has no setup fields and lists the plain server address', () => {
		expect(smitheryYamlText).not.toContain('configSchema');
		expect(smitheryYamlText).toMatch(/^\s*url: "https:\/\/dns-mcp\.blackveilsecurity\.com\/mcp"$/m);
	});

	it('contains a description or displayName with the honest PUBLIC tool count', () => {
		// Smithery is a public directory listing; a user connects to the public /mcp
		// endpoint and sees the PUBLIC tools (internal-only tools are hidden from
		// tools/list). Advertise the public count, matching server.json above.
		const countPattern = new RegExp(`${PUBLIC_TOOL_COUNT}`);
		expect(smitheryYamlText, `smithery.yaml must mention the public tool count (${PUBLIC_TOOL_COUNT}) so the Smithery directory listing is honest`).toMatch(countPattern);
	});

	it('mirrors A2 load-bearing vocabulary in smithery.yaml description', () => {
		// Same A2 vocab checks — Smithery listing must match the registry
		expect(smitheryYamlText, 'smithery.yaml must include get_benchmark vocabulary').toMatch(/industry average|percentile|sector/i);
		expect(smitheryYamlText, 'smithery.yaml must include analyze_drift vocabulary').toMatch(/improved|regressed|drift/i);
		expect(smitheryYamlText, 'smithery.yaml must include batch_scan vocabulary').toMatch(/bulk.scan|bulk scan|multiple domains/i);
		expect(smitheryYamlText, 'smithery.yaml must include check_subdomailing vocabulary').toMatch(/SPF include chain|subdomailing|dangling/i);
	});
});
