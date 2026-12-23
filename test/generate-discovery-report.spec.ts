// SPDX-License-Identifier: BUSL-1.1
/**
 * test/generate-discovery-report.spec.ts
 * 
 * Automatically discovers brand domains, performs RDAP correlation, classifies
 * the findings, and generates a fully Blackveil-branded PDF report.
 */

import { describe, expect, it } from 'vitest';
import { writeFileSync, mkdirSync, readFileSync } from 'fs';
import { dirname, join } from 'path';
import { runBrandAuditPipeline } from '../src/lib/brand-audit-pipeline';
import { generatePdf } from '../src/lib/pdf-engine';
import { SERVER_VERSION } from '../src/lib/server-version';
import {
    McpHttpClient,
    type BrandAuditReportEnvelope,
    type BrandAuditStatusResult,
} from './helpers/mcp-http-client';
import {
    buildDiscoveryReportModel,
    buildDiscoveryReportSidecar,
    type BrandAuditFindingLike,
    type BrandAuditResultLike,
} from './helpers/discovery-report-model';
import {
    buildBrandAuditBatchStartArgs,
    buildLocalDiscoveryOptions,
    parseReportGenerationEnv,
} from './helpers/report-generation-options';
import { renderDiscoveryReportHtml, type DiscoveryReportVariant } from './helpers/discovery-report-template';
import { fetchBrandAuditReportWithRetry } from './helpers/brand-audit-report-fetch';

const target = process.env.TARGET_DOMAIN || 'TARGET_DOMAIN_PLACEHOLDER';
const isPlaceholder = !target || target === 'TARGET_DOMAIN_PLACEHOLDER';
const BRAND_AUDIT_QUEUE_TARGET_BUDGET_MS = 300_000;
const BRAND_AUDIT_POLL_TIMEOUT_MS = 360_000;
const REPORT_GENERATION_TIMEOUT_MS = 420_000;

const assetsDir = join(__dirname, '../assets');
const logoFullBase64 = readFileSync(join(assetsDir, 'bv-logo-full.png')).toString('base64');
const logoMarkBase64 = readFileSync(join(assetsDir, 'bv-logo-mark.png')).toString('base64');

function extractSummaryTiers(summaryMeta: Record<string, unknown> | undefined): Parameters<typeof buildDiscoveryReportSidecar>[1]['tiers'] | undefined {
    const topLevelTiers = summaryMeta?.tiers;
    if (topLevelTiers && typeof topLevelTiers === 'object' && !Array.isArray(topLevelTiers)) {
        return topLevelTiers as Parameters<typeof buildDiscoveryReportSidecar>[1]['tiers'];
    }
    const discoveryPerformance = summaryMeta?.discoveryPerformance;
    if (discoveryPerformance && typeof discoveryPerformance === 'object' && !Array.isArray(discoveryPerformance)) {
        const tiers = (discoveryPerformance as { tiers?: unknown }).tiers;
        if (tiers && typeof tiers === 'object' && !Array.isArray(tiers)) {
            return tiers as Parameters<typeof buildDiscoveryReportSidecar>[1]['tiers'];
        }
    }
    return undefined;
}

describe('report generation option plumbing', () => {
    it('defaults MCP brand_audit_batch_start requests to deep discovery', () => {
        const options = parseReportGenerationEnv({ TARGET_DOMAIN: 'example.com' });

        expect(buildBrandAuditBatchStartArgs('example.com', options)).toMatchObject({
            domains: ['example.com'],
            min_confidence: 0.1,
            format: 'json',
            depth: 'deep',
        });
    });

    it('allows standard depth only when explicitly requested', () => {
        const options = parseReportGenerationEnv({
            TARGET_DOMAIN: 'example.com',
            BV_REPORT_DEPTH: 'standard',
        });

        expect(buildBrandAuditBatchStartArgs('example.com', options).depth).toBe('standard');
        expect(buildLocalDiscoveryOptions(options).depth).toBe('standard');
    });

    it('parses comma-separated public brand aliases for MCP and local discovery paths', () => {
        const options = parseReportGenerationEnv({
            TARGET_DOMAIN: 'example.com',
            BV_BRAND_ALIASES: 'Example Corp, example-pay,  ,Example Corp',
        });

        expect(options.brandAliases).toEqual(['example corp', 'example-pay']);
        expect(buildBrandAuditBatchStartArgs('example.com', options)).toMatchObject({
            brand_aliases: ['example corp', 'example-pay'],
        });
        expect(buildLocalDiscoveryOptions(options)).toMatchObject({
            brand_aliases: ['example corp', 'example-pay'],
        });
    });

    it('extracts tier counters from brand-audit summary metadata', () => {
        expect(extractSummaryTiers({
            tiers: {
                tier0Count: 1,
                tier1Count: 3,
                tier2Count: 1,
                tier3Count: 0,
                tier4Count: 0,
            },
        })).toMatchObject({
            tier0Count: 1,
            tier1Count: 3,
            tier2Count: 1,
        });
    });

    it('waits longer than the queued target budget before timing out report generation', () => {
        expect(BRAND_AUDIT_POLL_TIMEOUT_MS).toBeGreaterThan(BRAND_AUDIT_QUEUE_TARGET_BUDGET_MS);
        expect(REPORT_GENERATION_TIMEOUT_MS).toBeGreaterThan(BRAND_AUDIT_POLL_TIMEOUT_MS);
    });

});

describe.skipIf(isPlaceholder)('Automated Report Generation', () => {
    it('generates the report for a target domain', async () => {
        const reportOptions = parseReportGenerationEnv(process.env);

        // Route through the deployed MCP worker when BV_MCP_ENDPOINT is set.
        // Server-side brand_audit_batch_start runs discovery + RDAP +
        // classification through the queue consumer (300s/target budget),
        // which is the only synchronous-tool-budget escape hatch big enough
        // for tier-1 brands. Local fallback keeps the runner usable in CI.
        const mcpEndpoint = process.env.BV_MCP_ENDPOINT;
        const mcpToken = process.env.BV_MCP_TOKEN || process.env.BV_API_KEY;
        const existingAuditId = process.env.BV_MCP_AUDIT_ID;
        const mcp = mcpEndpoint ? new McpHttpClient(mcpEndpoint, mcpToken) : null;
        if (mcp) {
            console.log(`[0/4] Initializing MCP session at ${mcpEndpoint}...`);
            await mcp.initialize();
        }

        let primaryRegistrar = 'Unknown';
        let auditId: string | null = null;
        let sourceResult: BrandAuditResultLike | null = null;
        const sourceMode = mcp ? 'mcp' : 'local';

        if (mcp) {
            if (existingAuditId) {
                auditId = existingAuditId;
                console.log(`[1/4] Verifying reusable brand audit ${auditId} for ${target}...`);
                const status = await mcp.callToolStructured<BrandAuditStatusResult>('brand_audit_status', { auditId });
                const summary = status.findings.find(f => f.metadata?.summary === true);
                const md = summary?.metadata;
                const targetStatus = md?.targets?.find((candidateTarget: { target?: string }) => candidateTarget.target === target);
                if (md?.status !== 'completed' || targetStatus?.status !== 'completed') {
                    throw new Error(`BV_MCP_AUDIT_ID=${auditId} is not completed for ${target}: parent=${md?.status ?? 'unknown'} target=${targetStatus?.status ?? 'missing'}`);
                }
                console.log(`[1/4] Reusing completed brand audit ${auditId} for ${target}.`);
            } else {
                console.log(`[1/4] Enqueueing brand audit for ${target} (depth=${reportOptions.depthMode}, queue: 300s/target budget)...`);
                const startText = await mcp.callToolText('brand_audit_batch_start', buildBrandAuditBatchStartArgs(target, reportOptions));
                const idMatch = /auditId=([a-f0-9-]{8,})/i.exec(startText);
                if (!idMatch) throw new Error(`Could not extract auditId from batch_start response: ${startText.slice(0, 200)}`);
                auditId = idMatch[1];
                console.log(`auditId=${auditId}`);

                console.log(`[2/4] Polling brand_audit_status (5s interval, ~5min ETA)...`);
                const pollStartedAt = Date.now();
                const pollDeadline = Date.now() + BRAND_AUDIT_POLL_TIMEOUT_MS;
                let lastProgress = '';
                let lastParentStatus = 'unknown';
                let lastTargetStatus = 'unknown';
                while (true) {
                    const status = await mcp.callToolStructured<BrandAuditStatusResult>('brand_audit_status', { auditId });
                    const summary = status.findings.find(f => f.metadata?.summary === true);
                    const md = summary?.metadata;
                    const progress = md?.progress ?? '?/?';
                    const target0 = md?.targets?.[0];
                    lastParentStatus = String(md?.status ?? 'unknown');
                    lastTargetStatus = String(target0?.status ?? 'unknown');
                    if (progress !== lastProgress) {
                        console.log(`  status=${lastParentStatus} target=${lastTargetStatus} progress=${progress}`);
                        lastProgress = progress;
                    }
                    if (md?.status === 'completed' && target0?.status === 'completed') break;
                    if (md?.status === 'failed' || target0?.status === 'failed') {
                        throw new Error(`brand_audit failed: ${target0?.error ?? 'unknown error'}`);
                    }
                    if (Date.now() > pollDeadline) {
                        const elapsedMs = Date.now() - pollStartedAt;
                        throw new Error(`brand_audit_status polling timed out after ${elapsedMs}ms auditId=${auditId} parentStatus=${lastParentStatus} targetStatus=${lastTargetStatus} progress=${progress}. Reuse command: BV_MCP_AUDIT_ID=${auditId} npm run generate-report -- ${target}`);
                    }
                    await new Promise(r => setTimeout(r, 5_000));
                }
            }

            console.log(`[3/4] Fetching report and classifying candidates...`);
            const { result: inner } = await fetchBrandAuditReportWithRetry({
                auditId,
                target,
                callTool: (args) => mcp.callToolStructured<BrandAuditReportEnvelope>('brand_audit_get_report', args),
                onRetry: (attempt) => {
                    console.log(`  retry ${attempt}/5 for brand_audit_get_report (completed row not readable yet)`);
                },
            });

            const innerSummary = inner.findings.find((f: BrandAuditFindingLike) => f.metadata?.summary === true);
            if (typeof innerSummary?.metadata?.targetRegistrar === 'string') {
                primaryRegistrar = innerSummary.metadata.targetRegistrar;
            }
            console.log(`Primary Registrar: ${primaryRegistrar}`);

            sourceResult = inner;
            const preview = buildDiscoveryReportModel({ target, primaryRegistrar, result: inner });
            console.log(`Classified ${preview.counts.consolidated + preview.counts.shadowIt + preview.counts.indeterminate + preview.counts.impersonation} candidates: ${preview.counts.consolidated} consolidated, ${preview.counts.shadowIt} shadowIt, ${preview.counts.indeterminate} indeterminate, ${preview.counts.impersonation} impersonation`);
        } else {
            console.log(`[1/4] Running the brand audit for ${target} (local, without service bindings)...`);
            sourceResult = await runBrandAuditPipeline(target, buildLocalDiscoveryOptions(reportOptions));
            const summary = sourceResult.findings.find((f) => f.metadata?.summary === true);
            if (typeof summary?.metadata?.targetRegistrar === 'string') primaryRegistrar = summary.metadata.targetRegistrar;
            console.log(`Primary Registrar: ${primaryRegistrar}`);
        }

        if (!sourceResult) throw new Error('No discovery result available for report generation.');

        const reportModel = buildDiscoveryReportModel({ target, primaryRegistrar, result: sourceResult });
        const generatedAt = new Date();
        const dateStr = generatedAt.toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
        const renderPdf = async (variant: DiscoveryReportVariant, filePath: string): Promise<void> => {
            const html = await renderDiscoveryReportHtml({ model: reportModel, variant, generatedAt, logoBase64: logoFullBase64 });
            const pdf = await generatePdf(html, {
                displayHeaderFooter: true,
                headerTemplate: `
                    <div style="width: 100%; font-size: 8px; padding: 0 48px; display: flex; justify-content: space-between; align-items: center; font-family: sans-serif; color: #444444;">
                        <span style="display: flex; align-items: center; gap: 8px;">
                            <img src="data:image/png;base64,${logoMarkBase64}" width="16" />
                            Blackveil Security: ${variant === 'sales' ? 'internal sales version' : 'confidential'}
                        </span>
                        <span>${target}</span>
                    </div>`,
                footerTemplate: `
                    <div style="width: 100%; font-size: 8px; padding: 0 48px; display: flex; justify-content: space-between; font-family: sans-serif; color: #444444;">
                        <span>Generated on ${dateStr}</span>
                        <span>Blackveil DNS v${SERVER_VERSION}</span>
                        <span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>
                    </div>`,
                margin: { top: '60px', bottom: '60px', left: '0', right: '0' },
            });
            mkdirSync(dirname(filePath), { recursive: true });
            writeFileSync(filePath, pdf);
        };

        const reportsDir = join(__dirname, '../reports');
        const pdfPaths: Record<DiscoveryReportVariant, string> = {
            customer: process.env.BV_REPORT_PDF_PATH || join(reportsDir, `${target}-discovery-report.pdf`),
            sales: process.env.BV_REPORT_SALES_PDF_PATH || join(reportsDir, `${target}-sales-discovery-report.pdf`),
        };
        await Promise.all([renderPdf('customer', pdfPaths.customer), renderPdf('sales', pdfPaths.sales)]);
        const sidecarPath = process.env.BV_REPORT_JSON_PATH || join(reportsDir, `${target}-discovery-report.json`);
        mkdirSync(dirname(sidecarPath), { recursive: true });
        // Forward pipeline-stamped tiered-mode metadata from the brand_audit
        // report envelope so the sidecar emits the v4 shape when tiered mode
        // ran. Pipeline stamps discoveryMode + top-level tiers on the summary
        // finding only when effectiveDiscoveryMode === 'tiered'.
        const sourceSummary = sourceResult?.findings?.find?.((f: { metadata?: Record<string, unknown> }) => f.metadata?.summary === true);
        const summaryMeta = sourceSummary?.metadata as Record<string, unknown> | undefined;
        const summaryDiscoveryMode = summaryMeta?.discoveryMode === 'tiered' ? 'tiered' as const : undefined;
        const summaryTiers = extractSummaryTiers(summaryMeta);
        const sidecar = buildDiscoveryReportSidecar(reportModel, {
            auditId,
            sourceMode,
            generatedAt: generatedAt.toISOString(),
            serverVersion: SERVER_VERSION,
            runId: reportOptions.runId,
            requestedAt: reportOptions.requestedAt,
            depthMode: reportOptions.depthMode,
            ...(summaryDiscoveryMode ? { discoveryMode: summaryDiscoveryMode } : {}),
            ...(summaryTiers ? { tiers: summaryTiers as Parameters<typeof buildDiscoveryReportSidecar>[1]['tiers'] } : {}),
        });
        writeFileSync(sidecarPath, JSON.stringify(sidecar, null, 2));
        
        console.log(`[4/4] PDF report generated: ${pdfPaths.customer}`);
        console.log(`[4/4] Internal sales PDF generated: ${pdfPaths.sales}`);
        console.log(`[4/4] JSON sidecar generated: ${sidecarPath}`);
    }, REPORT_GENERATION_TIMEOUT_MS); // Large discoveries can use the full queued target budget plus rendering time.
});
