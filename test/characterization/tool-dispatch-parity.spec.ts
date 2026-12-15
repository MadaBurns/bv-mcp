// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { dispatchDirectTool } from '../../src/handlers/direct-dispatch';
import { DIRECT_DISPATCH_TOOLS, TOOL_REGISTRY, handleToolsList } from '../../src/handlers/tools';
import { isInternalOnlyTool } from '../../src/lib/config';
import { TOOLS, TOOL_SCHEMA_MAP } from '../../src/schemas/tool-definitions';

describe('tool dispatch characterization', () => {
	it('exposes every non-internal definition exactly once on the public tools/list surface', () => {
		const listed = handleToolsList().tools.map((tool) => tool.name);
		const expected = TOOLS.filter((tool) => !isInternalOnlyTool(tool.name)).map((tool) => tool.name);

		expect(listed).toEqual(expected);
		expect(new Set(listed).size).toBe(listed.length);
	});

	it('uses exactly the runtime argument schema for each advertised input', () => {
		expect(TOOLS.length).toBeGreaterThan(0);
		for (const tool of TOOLS) {
			const { $schema: _dialect, ...input } = z.toJSONSchema(TOOL_SCHEMA_MAP[tool.name]);
			expect(tool.inputSchema, tool.name).toEqual(input);
		}
	});

	it('routes every tool exactly once, without orphan or overlapping handlers', () => {
		const routes = [...Object.keys(TOOL_REGISTRY), ...DIRECT_DISPATCH_TOOLS];
		expect(routes.sort()).toEqual(TOOLS.map((tool) => tool.name).sort());
		expect(new Set(routes).size).toBe(routes.length);
	});

	it.each(['constructor', 'toString', '__proto__'])('does not dispatch inherited properties such as %s', async (name) => {
		const result = await dispatchDirectTool({
			name,
			args: {},
			validatedArgs: {},
			startTime: Date.now(),
			validDomain: '',
			effectiveFormat: 'full',
			ctx: () => ({ toolName: name, durationMs: 0 }),
		});
		expect(result.isError).toBe(true);
		expect(result.content[0].text).toContain('Unknown tool');
	});

	it('keeps internal-only tools out of public tools/list while retaining a dispatch path', () => {
		const publicNames = new Set(handleToolsList().tools.map((tool) => tool.name));
		for (const tool of TOOLS.filter((definition) => isInternalOnlyTool(definition.name))) {
			expect(publicNames.has(tool.name)).toBe(false);
			expect(tool.name in TOOL_REGISTRY || DIRECT_DISPATCH_TOOLS.has(tool.name)).toBe(true);
		}
	});
});
