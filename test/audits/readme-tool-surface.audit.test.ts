// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import githubSettings from '../../docs/github-settings.md?raw';
import scoringDocs from '../../docs/scoring.md?raw';
import troubleshootingDocs from '../../docs/troubleshooting.md?raw';
import packageReadme from '../../packages/dns-checks/README.md?raw';
import readme from '../../README.md?raw';
import resourcesSource from '../../src/handlers/resources.ts?raw';
import vscodePackageText from '../../extensions/vscode/package.json?raw';
import vscodeReadme from '../../extensions/vscode/README.md?raw';
import { TOOLS } from '../../src/schemas/tool-definitions';
import { INTERNAL_ONLY_TOOLS } from '../../src/lib/config';

// Public-facing count advertised in customer-facing prose. Internal-only tools
// (e.g. map_registrar_products) are removed from the public /mcp surface; the count
// tripwire on the full TOOLS.length lives in tool-count-ssot.audit.test.ts.
const PUBLIC_TOOL_COUNT = TOOLS.length - INTERNAL_ONLY_TOOLS.size;

describe('README tool surface', () => {
	it('keeps published PUBLIC tool counts and authoritative DNS infra tools current', () => {
		const toolCount = PUBLIC_TOOL_COUNT;

		expect(readme).toContain(`MCP%20tools-${toolCount}`);
		expect(readme).toContain(`current ${toolCount}-tool surface`);
		expect(readme).toContain(`${toolCount} MCP tools`);
		expect(readme).toContain('19 scoring categories');
		expect(readme).toContain('check_authoritative_dns_infra');
		expect(readme).toContain('check_root_server_set');
	});

	it('keeps supporting docs aligned with the authoritative DNS infra surface', () => {
		expect(githubSettings).toContain(`${PUBLIC_TOOL_COUNT} MCP tools`);
		expect(scoringDocs).toContain('Authoritative DNS Infrastructure');
		expect(scoringDocs).toContain('authoritative_dns_infra');
		expect(packageReadme).toContain('authoritative_dns_infra');
		expect(troubleshootingDocs).toContain('BV_INFRA_PROBE');
	});

	it('keeps MCP resources and VS Code extension metadata aligned with the tool registry', () => {
		const toolCount = PUBLIC_TOOL_COUNT;
		const checkToolCount = TOOLS.filter((tool) => tool.name.startsWith('check_') && !INTERNAL_ONLY_TOOLS.has(tool.name)).length;
		const vscodePackage = JSON.parse(vscodePackageText) as { description: string };

		expect(resourcesSource).toContain('TOOLS.length');
		expect(resourcesSource).toContain("tool.name.startsWith('check_')");
		expect(vscodeReadme).toContain(`**${toolCount} DNS & email security tools**`);
		expect(vscodeReadme).toContain(`${toolCount} tools are available`);
		expect(vscodeReadme).toContain(`## Tools (${toolCount})`);
		expect(vscodeReadme).toContain(`${checkToolCount} \`check_*\` tools`);
		expect(vscodePackage.description).toContain(`${toolCount} DNS & email security tools`);
	});
});
