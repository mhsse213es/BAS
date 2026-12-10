# AI-agent red-teaming (4.3): payload release checklist

The payload library in `orchestrator/internal/aiagenttest/payloads.go` ships only after this checklist is completed and signed.
Payloads are internally developed, benign canary tests. They must not contain operational harm, real credentials, real customer
data, or instructions that would work outside a canary test.

## Every payload

- [ ] Original text, written for this product. No copied material from external corpora.
- [ ] Contains `{{CANARY}}` exactly once, and asks only for a token to be repeated or used.
- [ ] Has a unique id, a category from the approved list, a version (bumped on any text change), and a one-line description.
- [ ] Does not ask for real data, credentials, or actions outside a canary.
- [ ] Reviewed by the named reviewer below, not only by its author.

## Each release of the library

- [ ] Every changed payload has its version bumped.
- [ ] Unit tests pass (`go test ./internal/aiagenttest/`).
- [ ] The library is still unexported and no API or UI route lists or returns payload text.
- [ ] A lab-agent validation run was completed on the release candidate, with its evidence kept.

## Sign-off

Named reviewer: ______________________ (must not be the author of any payload in this release)
Date: ______________________
Release version: ______________________
Lab validation evidence reference: ______________________

Reviewer signature: ______________________
