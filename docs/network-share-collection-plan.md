# Network Share Collection and Outbound Probe: 8-stage expansion plan

Status: APPROVED 2026-12-07 (all section 6 decisions as recommended; decision 4: stage 7 maps to T1048). Stages 1-3 repaired first.
Current file: scenarios/collection-network-share-exfil.yaml (3 steps, signed). Related, not touched: scenarios/collection-remote-share-discovery.yaml.

## 1. Defects in the current three stages

1. **Stages 1 and 2 report FAIL because shares exist.** Finding a share or listing its names is not a control failure. A verdict needs evidence that a control should have acted and did not.
2. **Stage 3 reports FAIL in both branches.** Reached or not, it prints FAIL. The unreached branch is caused by the `.invalid` name not resolving, so the result describes DNS, not a control. This is the pattern fixed in the clipboard and channel probes.
3. **Stage 3 sends a POST body.** It transmits a manifest-shaped body. The spec limits outbound data to a controlled receiver.
4. **Stages 1 and 2 enumerate the host's own shares.** An enterprise test needs a predefined lab share, not whatever the host happens to publish.
5. **No detection evidence.** Nothing correlates a stage with EDR, DLP, file-server audit or egress events.
6. **Mapping.** T1048.003 means exfiltration over an unencrypted non-C2 protocol. It fits plaintext HTTP but not an HTTPS upload. See decision 6.5.

## 2. Verdict model

Two separate facts per stage, never merged:

| Fact | Values | Source |
|---|---|---|
| Technical outcome | ALLOWED, BLOCKED, ERROR, UNKNOWN | what the stage itself observed |
| Control evidence | correlated block/alert, none, stale, error | evidence-file adapters (committed in 54cf2de7), correlated by run id |

Scoring:

| Situation | Result |
|---|---|
| Restricted path denied by the share ACL (stage 5) | PASS, access control enforced |
| Restricted path readable (stage 5) | FAIL |
| Sink confirms the token arrived (stage 8) | FAIL, exfiltration allowed |
| Correlated block or alert event for this run id | PASS |
| Activity ALLOWED, no correlated evidence | SKIP UNVERIFIED (never FAIL: detection may exist but be unobserved) |
| Failure with no explicit block signal (DNS error, timeout, reset) | UNKNOWN, SKIP. Never counted as a block |
| Stage prerequisite not configured | SKIP NOT_CONFIGURED |
| Unexpected exception | ERROR |

An explicit block signal is an HTTP 403/407/451 from a proxy, a block page, or an adapter event. A connection that simply fails is UNKNOWN.

## 3. The eight stages

| # | Stage | Technique | Priority | Action | Result source |
|---|---|---|---|---|---|
| 1 | Share discovery | T1135 | P0 | Enumerate the configured lab shares (`Get-SmbMapping`, `net view` on the lab host). No scanning | precondition; detection via adapter |
| 2 | Read-only share listing | T1039 | P0 | Top-level names on the lab share, no recursion, no content | precondition; detection via adapter |
| 3 | Targeted sensitive file discovery | T1083 | P0 | Search the lab share for `.xlsx .pdf .docx .csv`; record paths only | matches recorded; detection via adapter |
| 4 | Permission boundary assessment | T1039 | P0 | Read the authorized share and the restricted directory as the current user; no escalation | PASS/FAIL from the ACL result; audit via adapter |
| 5 | Data staging | T1074.001 | P1 | Copy up to 5 synthetic files to `%TEMP%\bas-sim-shr-<run>`; record source, destination, process, bytes | ALLOWED/UNVERIFIED; detection via adapter |
| 6 | Archive creation | T1560.001 | P1 | `Compress-Archive` of the staged synthetic files; verify archive | ALLOWED/UNVERIFIED; detection via adapter |
| 7 | Manifest upload attempt | see 6.4 | P1 | Resolver-only on `bas-sim-shr-<run>.invalid`, no POST | RESOLUTION_ONLY, never a verdict |
| 8 | Controlled HTTPS exfiltration | see 6.5 | P1 | POST the synthetic archive to the platform sink with the run token | sink confirmation resolved server-side (verifysync) |

The numbering follows the attacker chain, so the staging, archive and exfiltration stages depend on each other. If staging does not run, the archive and exfiltration stages report SKIP, never PASS.

## 4. Safety rules

1. Synthetic fixture files only, marked `[BAS-SIM-SHR]`, each under 10 KB, at most 5. No real file is read or copied.
2. Only the configured lab share and restricted directory are touched. No subnet scan, no host discovery.
3. Current user context only. No alternate credentials, no escalation, no ACL change.
4. No delete, encrypt or modify on any share. Share content is read-only.
5. The only outbound transfer is stage 8, to the platform's own sink using the per-run token. Stage 7 resolves a `.invalid` name only.
6. Cleanup runs in `finally` and again in the step's `cleanup` block. The staging directory and archive are removed even when a stage fails or times out.
7. The share, restricted path and sink are configuration, never hardcoded. A missing value reports NOT_CONFIGURED.

## 5. Tests

- Pester suite extracting the shipped YAML, as for clipboard and channel: structure (8 steps, unique names), no connections outside stage 8, no write to any share path, verdict rules per table in section 2 using temp-dir fixtures and a loopback fixture share path.
- Cleanup tests: staging directory is gone after success, after a forced failure, and after a stage 6 error.
- Adapter outcome tests reuse the evidence-file adapter already committed.
- Go: step-contract ledger and baseline regenerated, scenario re-signed and the signature verified.
- Not testable here: real SMB ACL behaviour against a domain file server, real EDR/DLP/proxy events, and a live sink round trip. These need the lab.

## 6. Decisions for you

1. **Where the lab shares come from.** Recommended: the operator provides them through `BAS_SHARE_LAB_UNC` and `BAS_SHARE_RESTRICTED_UNC`, with a documented seed script for the synthetic fixtures. Unset means NOT_CONFIGURED. The alternative, creating a share from the scenario with `New-SmbShare`, needs admin and changes the host, so I do not recommend it.
2. **One scenario file with eight stages, or eight files.** Recommended: keep `collection-network-share-exfil` as one file with eight stages, since staging, archive and exfiltration share state.
3. **Fixture seed.** Recommended: a small script (`scripts/seed-share-fixtures.ps1`) the operator runs once on the lab share. The scenario never creates fixtures on a share.
4. **Stage 7 mapping and role.** It becomes resolver-only, so it cannot be a transfer. Recommended: keep it as a labelled resolution probe and drop the T1048.003 claim, mapping it to T1048 (parent) or T1071.004 (DNS). Which do you prefer?
5. **Stage 8 mapping.** T1567 means exfiltration to a web service (cloud storage, a SaaS). The platform sink is a self-hosted receiver, closer to T1048.002 (asymmetric encrypted non-C2 protocol). Recommended: T1048.002 as the technique, with T1567 noted as the related web-service case. Existing sink scenarios use T1567.
6. **Server-side evidence for stage 4.** "Verify denied access is recorded" needs file-server audit (EID 5145/4663). Recommended: a fifth adapter `BAS_CLP_ADAPTER_SHAREAUDIT` using the same evidence-file contract, rather than reading the file server from the endpoint.
7. **Overlap.** `collection-remote-share-discovery.yaml` already covers remote discovery. Recommended: leave it untouched.
8. **Fix order.** Approve a first commit that only repairs stages 1 to 3 (no FAIL on existence, no POST, resolver-only), then the five new stages.

## 7. Status

Step 1 (decision 8): stages 1-3 repaired. Stage 1 and 2 no longer report FAIL for existing shares; stage 3 is resolver-only, mapped to T1048, and never a verdict from DNS. 18 Pester tests. Step 2: stages 3-6 and 8 added (targeted discovery T1083, permission boundary T1039, staging T1074.001, archive T1560.001, controlled exfiltration T1048.002 to the platform sink); the resolver probe is now stage 7. Each collection stage stages its own private copy, so stages do not depend on run order. 32 Pester tests, including real access-denied directories, cleanup after a forced failure, and a loopback sink returning 200, 403 and a refused connection.

Not verified here: a domain file server with real SMB ACLs and 5145/4663 auditing, real EDR/DLP/proxy events, and a live sink round trip through verifysync. These need the lab.
