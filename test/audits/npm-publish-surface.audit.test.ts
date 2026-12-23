// Audit test: the root npm package must publish only the compiled CLI/API
// surface, not repository internals such as docs, tests, scripts, workflow
// files, private config examples, or build caches.

import packageJsonText from '../../package.json?raw';
import readme from '../../README.md?raw';
import sdkReadme from '../../packages/dns-checks/README.md?raw';
import sdkJsonText from '../../packages/dns-checks/package.json?raw';
import serverJsonText from '../../server.json?raw';
import { describe, expect, it } from 'vitest';

const sdk = JSON.parse(sdkJsonText) as { name: string; description: string };
const pkg = JSON.parse(packageJsonText) as { name: string; keywords: string[]; files?: unknown; description?: unknown };
const serverJson = JSON.parse(serverJsonText) as { description?: unknown };

describe('npm publish surface audit', () => {
	it('root package has a plain-text description (npm otherwise falls back to the first README line)', () => {
		expect(typeof pkg.description).toBe('string');
		const description = String(pkg.description);
		expect(description.length).toBeGreaterThan(0);
		expect(description.startsWith('<')).toBe(false);
		expect(description).not.toMatch(/open[- ]source/i);
	});

	it('identifies the two npm packages and links readers to the companion package', () => {
		expect(pkg.description).toMatch(/MCP server/i);
		expect(pkg.description).toMatch(/\bCLI\b/);
		expect(sdk.description).toMatch(/\bSDK\b/);
		expect(sdk.description).toMatch(/scoring/i);
		expect(readme).toContain(`(https://www.npmjs.com/package/${sdk.name})`);
		expect(sdkReadme).toContain(`(https://www.npmjs.com/package/${pkg.name})`);
	});

	it('includes DNS, mail and transport terms in the CLI package keywords', () => {
		expect(pkg.keywords).toEqual(expect.arrayContaining(['dns', 'email-security', 'spf', 'dkim', 'dmarc', 'mcp', 'mcp-server', 'cli']));
	});

	it('root package has an explicit files allowlist', () => {
		expect(pkg.files).toEqual(['dist', 'LICENSE', 'README.md']);
	});

	it('root package files allowlist excludes internal repo surfaces', () => {
		const files = Array.isArray(pkg.files) ? pkg.files.map(String) : [];
		const forbidden = ['.github', '.dev', 'docs', 'scripts', 'test', 'src', 'packages', 'crates', 'conductor'];
		const offenders = files.filter((entry) => forbidden.some((prefix) => entry === prefix || entry.startsWith(`${prefix}/`)));

		expect(offenders, `Root package.json files allowlist exposes internal paths: ${offenders.join(', ')}`).toEqual([]);
	});

	it('describes the DNS checks SDK without advertising the MCP server or CLI', () => {
		const { keywords } = JSON.parse(sdkJsonText) as { keywords: string[] };
		expect(keywords).toEqual(expect.arrayContaining(['dns', 'email-security', 'spf', 'dkim', 'dmarc', 'sdk']));
		for (const term of ['mcp', 'mcp-server', 'cli']) expect(keywords).not.toContain(term);
	});

	it('MCP Registry description fits the published schema limit', () => {
		expect(typeof serverJson.description).toBe('string');
		expect(
			(serverJson.description as string).length,
			'MCP Registry rejects server.json descriptions longer than 100 characters',
		).toBeLessThanOrEqual(100);
	});

	it('MCP Registry declares the npm stdio package at the same version as the release', () => {
		const registry = JSON.parse(serverJsonText) as {
			name: string;
			version: string;
			packages?: { registryType: string; identifier: string; version: string; transport: { type: string } }[];
		};
		const { version, mcpName } = JSON.parse(packageJsonText) as { version: string; mcpName: string };
		const npm = registry.packages?.find((p) => p.registryType === 'npm');
		expect(npm, 'server.json should list the blackveil-dns npm package beside the remote').toBeDefined();
		expect(npm?.identifier).toBe(pkg.name);
		expect(npm?.transport.type).toBe('stdio');
		// The registry checks this version exists on npm, so it must match the release.
		expect(npm?.version).toBe(registry.version);
		expect(registry.version).toBe(version);
		// The registry verifies npm ownership through package.json's mcpName.
		expect(mcpName).toBe(registry.name);
	});
});
