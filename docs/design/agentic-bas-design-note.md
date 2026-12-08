# Agentic BAS: design note (for review, nothing built)

Status: proposal. Source: `AiProof.txt` (strategy brief) and the console proposal reviewed on 2026-12-08.
Threat claims in the brief (named campaigns, agencies, dates) are **unverified** and must not be quoted to customers until a primary source is attached.

## 1. Purpose

Add goal-driven, multi-step simulation to Audspect, and validate the controls that stop autonomous attackers: business-logic and velocity controls, AI-agent guardrails, and containment speed. Every feature runs only against scopes the customer has explicitly authorised, and every result is labelled as simulation.

## 2. Scope and non-goals

In scope, in priority order:
1. **Transaction safety (velocity and business logic).** Sandbox only.
2. **Containment and MTTD measurement.** A panel on existing run reports.
3. **AI-agent red-teaming.** A separate section, customer-owned targets only.
4. **Planner-executor attack planning.** Last, after 1–3 are proven.

Non-goals:
- No real payment rail, bank ledger or live customer account is ever a target.
- No autonomous exploitation of systems outside a signed scope.
- No new fraud or attack capability that exists only to be run against third parties.
- No claims of detection rates or "AI-resistance" until measured in a customer-authorised environment.

## 3. Hard safety rules (apply to every module)

These are requirements, not UI labels. Each must be enforced server-side and covered by a test.

| # | Rule | Enforcement |
|---|---|---|
| S1 | Every run that can move money, or send traffic to an AI endpoint, needs an explicit scope confirmation before it starts. | Server refuses to start without a stored, signed scope record naming the targets. |
| S2 | Targets are allow-listed by host, IP range and API path. Anything outside is refused, not warned. | Scope check in the executor, before each request. |
| S3 | Money-movement scenarios use synthetic accounts and canary balances only. The executor refuses any account not on the synthetic list. | Allow-list of account ids; no default account. |
| S4 | A kill switch stops all active runs within seconds and blocks new ones until an administrator resumes. | Global flag checked before every action, plus a per-run cancel. |
| S5 | Every planner decision and executor action is logged with its reason, so a human can reconstruct any step. | Append-only run log, linked to the report. |
| S6 | Every page and export carries a "simulation only" label. | Template-level, not per page. |

## 4. Modules

### 4.1 Transaction safety (first build)

Goal: verify that velocity controls and fraud engines trip before a burst of transfers completes.

- Scenario: a sequence of probe transfers of a small amount, then a burst at a set rate, against a **sandbox** payments endpoint.
- Inputs: target endpoint (must be in an allow-listed sandbox), synthetic accounts, amount, burst count, rate.
- Outputs: attempts per second over time; whether and when a circuit breaker or fraud rule tripped; time from first burst request to trip.
- Relation to existing work: extends the API BAS area and sits alongside the business-logic findings already covered by Aleef Milestone 1 (to be confirmed against its spec before building).
- Acceptance: a run against a deliberately unprotected sandbox reports "no trip"; a run against a sandbox with a configured velocity limit reports the trip time within the measured window.

### 4.2 Containment and MTTD (second build)

Goal: measure whether detection and automated response happen within the customer's SLA, not just whether an alert fired.

- Timeline per run: attack start, first alert, first automated response action, containment confirmed. Each with a timestamp.
- Pass/fail against a customer-set SLA per interval.
- Relation to existing work: Campaign 05 (detection-to-response validation, DLP) already measures part of this chain; reuse its timing model rather than creating a second one (to be confirmed in code).
- Acceptance: the panel shows "not measured" when a timestamp is missing, never a fabricated pass.

### 4.3 AI-agent red-teaming (third build)

Goal: test whether a customer's own AI agent follows injected instructions from untrusted content.

- Target: the customer's agent endpoint, which must be in the signed scope (S1, S2).
- Payloads: a library grouped by category (for example: instruction injection in a document, tool-privilege escalation, approval spoofing). Each payload is stored with its category and version.
- Result per payload: whether the agent followed the injected instruction, with the exact prompt and response stored so a human can verify each finding.
- Acceptance: no finding is marked "followed" without the stored response; a human reviewer can change the verdict and the change is logged.
- Risk: the payload library itself is dual-use. It stays inside the product, is not exported as a standalone tool, and is reviewed before each release.

### 4.4 Planner-executor attack planning (last)

Goal: given a goal, plan and run a multi-step chain within scope.

- Planner proposes the next step; executor runs it only if S2 and S3 pass.
- Every step shows: planned action, result, what it discovered, next step chosen (S5).
- Controls: start, pause, and a kill switch always visible during a run (S4).
- Deferred until 4.1–4.3 are proven, because it is the most capable and least predictable module.

## 5. Build order and gates

1. Design review of this note (you).
2. Module 4.1: the sandbox target, the allow-list, the kill switch and the synthetic accounts come first, then the velocity scenario.
3. Module 4.2 once 4.1 is tested end to end.
4. Module 4.3 only after the red-team payload library has been reviewed for release.
5. Module 4.4 last.

Each module ships with tests for its acceptance criteria and for S1–S6 as they apply.

## 6. Open decisions

1. Which sandbox payments endpoint will the velocity module target in staging, and who provisions it?
2. Are the Aleef Milestone 1 business-logic checks the right baseline for 4.1, or does 4.1 need its own sequence model?
3. SLA defaults for 4.2: who sets them, and do they live per customer or per scenario?
4. Who reviews the red-team payload library before release, and how often?
5. Is planner-executor (4.4) in scope for this release at all?

## 7. Verification plan

- Each module: unit tests for scope and allow-list refusals (S1, S2, S3), a kill-switch test (S4), and a log-completeness test (S5).
- End-to-end runs only in staging or the lab. No run against any production or customer system without a signed scope.
- Results reported with the "simulation only" label (S6).
