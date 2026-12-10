# Agentic BAS: QA log

Design source: `docs/design/agentic-bas-design-note.md`. Module status is tracked here, with what was verified and what was not.

## 4.1 Transaction safety: velocity probe, lab run, 2026-12-09

**Environment.** Orchestrator `bas-orchestrator:1.9.9.9` on the lab server (Wi-Fi address 192.168.1.37, Docker bridge subnet 172.18.0.0/16). Sandbox target: the standalone synthetic bank from the `aleef-lab-bank` branch (commit 40b1cd7c), built for linux/amd64, SHA-256 `dd75c4c0c32180260533`, listening on `http://192.168.1.37:8089`. The bank has no velocity or circuit-breaker control.

**Engagement.** Environment `lab`, target scope covering 192.168.1.37 only, `simulatedRail: true`, `simulatorAccounts: [acc_1]`, `simulatorBeneficiaries: [ben_5]`, operation `POST /v2/payments`, token reference `LAB_ALICE` (secret supplied through setup.conf, never printed).

**Probe.** One probe payment of 1 unit, then a burst of 20 payments of 1 unit at 5 requests per second.

**Result.** HTTP 200 from the probe route. `statusCounts: {"201": 20}`, `tripped: false`, no stop reason. All 21 payments were accepted by the sandbox.

**What this shows.** This sandbox accepted a 20-payment burst at 5 per second with no velocity control.

**What this does not show.** It does not show that a control with a higher threshold, a longer window or a different rule would also fail to trip at this rate. Testing that needs a larger burst, a different rate, or a target that has a control.

**Issues found during the run (all fixed on `main`):**
- The probe sent no credential, so a bank requiring a bearer token would answer 401 to every request and the probe could never report a trip. Fixed: the probe now sends a token from a secret reference the engagement declares (`f604c9b9`).
- The console's WebSocket upgrades through the request-tracing wrapper failed. Fixed: the wrapper passes `Hijack` through (`d3739b35`).
- A Docker container could not reach the bank on the server's Wi-Fi address. Cause: UFW's default policy blocks incoming traffic. Fixed on the server by allowing 8089 from 172.18.0.0/16 only. Not a code change.

**Not verified.** The probe was run once, against one target, at one burst size and rate. The engagement's window, the scope and the token reference were all checked by the server. The console panel was checked by its unit tests and the build, not by a browser run.

## 4.2 Containment and MTTD: status

- Implemented on `main`: measurement core (`internal/responsetiming`), adapters for run start, detections, response actions and containment, the detection loader from the verification store, and `GET /api/runs/{runId}/response-timing`.
- Tested: unit tests for the core and adapters, and database-backed tests for the endpoint's empty-run and run-start-only cases.
- Not verified: an end-to-end timing run with a real approved detection, a real completed response action and a real containment verdict. Not verified: agreement between the detection stage and the existing `mttdMs`. Not built: the report panel and configurable SLA settings.

## 4.3 AI-agent red-teaming and 4.4 planner

Not started. Both need decisions recorded in the design note (payload library review, planner model and cost limit).
