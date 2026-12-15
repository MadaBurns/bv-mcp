// test/access-log-enrich-wiring.spec.ts
// Guards that the enrichment fields exist on ExecuteMcpRequestOptions and are
// read by the shared HTTP options builder. Source-level assertion (no Worker boot needed).
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(['../src/mcp/execute.ts', '../src/mcp/http-request.ts'], {
	query: '?raw',
	import: 'default',
	eager: true,
}) as Record<string, string>;
const execSrc = sources['../src/mcp/execute.ts'];
const httpSrc = sources['../src/mcp/http-request.ts'];

describe('access-log enrichment wiring', () => {
	it('ExecuteMcpRequestOptions declares the new enrichment fields', () => {
		for (const f of ['region?', 'city?', 'latitude?', 'longitude?', 'asn?', 'asOrg?', 'analyticsQueue?', 'analyticsPiiLevel?']) {
			expect(execSrc).toContain(f);
		}
	});
	it('the HTTP builder reads cf.asn/asOrganization and passes analyticsQueue + pii level', () => {
		expect(httpSrc).toContain("asn: typeof cfProps?.asn === 'number' ? cfProps.asn : undefined");
		expect(httpSrc).toContain('asOrg: cfProps?.asOrganization');
		expect(httpSrc).toContain('analyticsQueue: c.env.MCP_ANALYTICS_QUEUE');
		expect(httpSrc).toContain('parseAnalyticsPiiLevel(c.env.ANALYTICS_PII_LEVEL)');
	});
});
