import { describe, it, expect } from 'vitest';
import { handlePromptsList, handlePromptsGet } from '../src/handlers/prompts';

describe('handlePromptsList', () => {
	it('returns an object with a prompts array of exactly 7 items', () => {
		const result = handlePromptsList();
		expect(result).toHaveProperty('prompts');
		expect(result.prompts).toHaveLength(7);
	});

	it('each prompt has name, description, and arguments', () => {
		const { prompts } = handlePromptsList();
		for (const prompt of prompts) {
			expect(prompt).toHaveProperty('name');
			expect(prompt).toHaveProperty('description');
			expect(prompt).toHaveProperty('arguments');
			expect(Array.isArray(prompt.arguments)).toBe(true);
		}
	});

	it('includes all expected prompt names', () => {
		const { prompts } = handlePromptsList();
		const names = prompts.map((p) => p.name);
		expect(names).toContain('full-security-audit');
		expect(names).toContain('email-auth-check');
		expect(names).toContain('policy-compliance-check');
	});

	it('all prompts require a domain argument', () => {
		const { prompts } = handlePromptsList();
		for (const prompt of prompts) {
			const domainArg = prompt.arguments.find((a) => a.name === 'domain');
			expect(domainArg).toBeDefined();
			expect(domainArg!.required).toBe(true);
		}
	});

	it('policy-compliance-check has an optional minimum_grade argument', () => {
		const { prompts } = handlePromptsList();
		const prompt = prompts.find((p) => p.name === 'policy-compliance-check')!;
		const gradeArg = prompt.arguments.find((a) => a.name === 'minimum_grade');
		expect(gradeArg).toBeDefined();
		expect(gradeArg!.required).toBe(false);
	});
});

describe('handlePromptsGet', () => {
	it('checks access before optional paid brand checks and keeps omitted evidence unmeasured', () => {
		const { messages } = handlePromptsGet({ name: 'attack-surface-assessment', arguments: { domain: 'example.test' } });
		const { text } = messages[0].content;
		expect(text).toMatch(/scan_domain.*assess_spoofability.*example\.test/);
		expect(text).toMatch(/get_access_context.*paid.*check_lookalikes.*check_shadow_domains/);
		expect(text).toContain('unmeasured');
	});

	it('uses matching benchmark cohorts and withholds unmeasured comparisons', () => {
		const result = handlePromptsGet({ name: 'provider-benchmark', arguments: { domain: 'example.test' } });
		const text = result.messages[0].content.text;
		expect(text).toContain('score or scoring profile is missing');
		expect(text).toContain('profile to get_benchmark');
		expect(text).toContain('get_provider_insights with provider and the same profile');
		expect(text).toContain('percentile rank only if measured');
	});

	it('returns messages for full-security-audit', () => {
		const result = handlePromptsGet({ name: 'full-security-audit', arguments: { domain: 'example.com' } });
		expect(result).toHaveProperty('description');
		expect(result).toHaveProperty('messages');
		expect(result.messages).toHaveLength(1);
		expect(result.messages[0].role).toBe('user');
		expect(result.messages[0].content.type).toBe('text');
		expect(result.messages[0].content.text).toContain('example.com');
		expect(result.messages[0].content.text).toContain('scan_domain');
	});

	it('returns messages for email-auth-check', () => {
		const result = handlePromptsGet({ name: 'email-auth-check', arguments: { domain: 'test.org' } });
		expect(result.messages).toHaveLength(1);
		expect(result.messages[0].content.text).toContain('test.org');
		expect(result.messages[0].content.text).toContain('check_spf');
		expect(result.messages[0].content.text).toContain('check_dmarc');
		expect(result.messages[0].content.text).toContain('check_dkim');
		expect(result.messages[0].content.text).toContain('check_mta_sts');
	});

	it('returns messages for policy-compliance-check with default grade', () => {
		const result = handlePromptsGet({ name: 'policy-compliance-check', arguments: { domain: 'corp.io' } });
		expect(result.messages).toHaveLength(1);
		expect(result.messages[0].content.text).toContain('corp.io');
		expect(result.messages[0].content.text).toContain('compare_baseline');
		expect(result.messages[0].content.text).toContain('"B"');
	});

	/**
	 * `compare_baseline` returns THREE states; this prompt is handed to an LLM, so
	 * telling it to "Report pass/fail" instructs the model to collapse the third
	 * into one of two. Failure mode: a domain that does not resolve returns
	 * INCONCLUSIVE, the model picks the nearer of the two states it was asked for
	 * — most likely "fail" — and writes that into a client's report. The tool does
	 * the right thing and the prompt undoes it.
	 */
	it('does not instruct the model to binarise the three-state verdict', () => {
		const result = handlePromptsGet({ name: 'policy-compliance-check', arguments: { domain: 'corp.io' } });
		const text = result.messages[0].content.text;

		expect(text).not.toContain('Report pass/fail');
		// Names the third state explicitly, so the model has somewhere to put it.
		expect(text.toLowerCase()).toContain('inconclusive');
		// And tells it what that state means rather than leaving it to guess.
		expect(text).toContain('passed');
	});

	it('uses custom minimum_grade when provided', () => {
		const result = handlePromptsGet({
			name: 'policy-compliance-check',
			arguments: { domain: 'corp.io', minimum_grade: 'A' },
		});
		expect(result.messages[0].content.text).toContain('"A"');
	});

	it('throws for unknown prompt name', () => {
		expect(() => handlePromptsGet({ name: 'nonexistent' })).toThrow(
			expect.objectContaining({ name: 'JsonRpcClientError', code: -32602, message: 'Invalid prompt name: nonexistent' }),
		);
	});

	it('throws a client INVALID_PARAMS error when name parameter is missing', () => {
		expect(() => handlePromptsGet({})).toThrow(
			expect.objectContaining({ name: 'JsonRpcClientError', code: -32602, message: 'Missing required parameter: name' }),
		);
	});

	it('throws a client INVALID_PARAMS error when name is not a string', () => {
		expect(() => handlePromptsGet({ name: 42 })).toThrow(
			expect.objectContaining({ name: 'JsonRpcClientError', code: -32602, message: 'Missing required parameter: name' }),
		);
	});

	it('throws a client INVALID_PARAMS error for schema-invalid arguments', () => {
		expect(() => handlePromptsGet({ name: 'full-security-audit', arguments: {} })).toThrow(
			expect.objectContaining({ name: 'JsonRpcClientError', code: -32602, message: expect.stringMatching(/^Invalid domain: /) }),
		);
	});
});
