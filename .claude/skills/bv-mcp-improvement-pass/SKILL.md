---
name: bv-mcp-improvement-pass
description: Use when asked to review this MCP and write a prompt that improves it, then run it — "write a prompt to improve this mcp and run it", "ensure this mcp is production ready", "review the server as a security engineer and fix what you find", "do a general improvement pass". The focus (production readiness, a security persona, a broad review, or anything else) comes from the request. Covers reading recent work first so the prompt does not redo shipped changes, showing the prompt, then running it through the normal sidequest flow.
---

# bv-mcp-improvement-pass — review, write the prompt, run it

**The prompt is only as good as what it knows has already shipped.** A pass that
ignores recent work re-proposes merged fixes and re-opens settled decisions.

This skill is a procedure, not a list of focuses. It owns no tickets: the run goes
through the regular sidequest flow, which files whatever tickets it needs.

## 1. Take the focus from the request

Restate the focus in one sentence, in the person's words ("production readiness",
"a security engineer's view", "general review"). Do not substitute a preset list. If
the request names no focus, say so, take the broadest reading, and state it.

## 2. Read recent work before writing anything

Run these in the repo root, each as its own call:

```bash
git log --oneline -40
gh pr list --state open --limit 30
gh issue list --state open --limit 30
```

Also read the Sidequest board (open and recently done tickets) and the last few
`CHANGELOG.md` entries. Write down, as a short list, what is shipped, in flight, or
deliberately declined. Before proposing any theme, search merged PRs and closed
issues for it (`gh pr list --state merged --search "<term>"`). Anything on the list
is excluded from the prompt, or marked "extend, do not redo".

## 3. Ground the focus in the code

Open only the areas the focus touches and cite the file paths you read. Do not state
counts, versions or behaviours from memory; measure them. The tool counts in
`CLAUDE.md` are audit-pinned, so quote them from there instead of recomputing.

## 4. Write the prompt

It carries: the focus; the exclusion list from step 2; the concrete areas to
examine; the output wanted (findings ranked by impact, each with evidence and a
proposed change, plus a failing test where one is practical); and the repo's rules
for the area, by pointing at the skill rather than restating it:

| Area the prompt touches | Point the prompt at |
|---|---|
| Weights, grades, `passed`, corpus statistics | `bv-mcp-scoring` |
| Writing or changing a check, findings, abstention, budgets | `bv-mcp-check-conventions` |
| SSRF, auth tiers, quotas, error wording | `bv-mcp-security-surface` |
| Test layout, mocks, flakes | `bv-mcp-testing` |
| Landing the resulting PRs | `bv-mcp-merge-queue` |

Tell the prompt that this repo is public: own words only, no copied vendor text, no
customer names (CONTRIBUTING.md, "Third-party intellectual property").

## 5. Show it, then run it

Print the full prompt in a fenced block and say what it excludes and why. Then run
it through the normal sidequest flow: that flow decides inline versus routed work,
files its own tickets and dispatches. Do not invent a ticket format here, and do not
reword the prompt to get past a refused dispatch. If the person said "just run it",
still show the prompt, but do not wait for a reply.

## Guardrails

- A finding that wants a scoring weight change is reported, not applied: weight
  changes re-grade every customer.
- Deploy, publish and tags are operator-run; the pass ends at reviewed branches or PRs.
- A finding without evidence is dropped. Say what was checked and what was not.
