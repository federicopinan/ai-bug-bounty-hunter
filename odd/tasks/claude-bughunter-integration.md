# Claude BugHunter integration
Objective: integrate the source capabilities while preserving existing flows and data.
Branch: feature/claude-bughunter-integration | Delivery: ask-on-risk | Tests: existing source and destination suites

## Specs
- S1: “Gentle querido quiero que agregues todo lo que tiene el fodler @Claude-BugHuner es decir las features y novedades que tiene ese repo lo agregues al ai-bug-bounty-hunter”
- S2: “Integrar todo (recomendado)” — “Buscar paridad completa y adaptar las capacidades al proyecto existente, preservando sus flujos y datos.”

## Tasks
- [ ] T1 S1-S2: Inventory capabilities, licenses, compatibility and regression checks; route: parent; commit: pending.
- [ ] T2 S1-S2: Integrate scope and persistence safely; route: delegated scope-contract tests, then parent; status: in progress; commit: pending.
- [ ] T3 S1-S2: Integrate recon and mapping; route: parent; commit: pending.
- [ ] T4 S1-S2: Integrate hunt, validation and resume; route: parent; commit: pending.
- [ ] T5 S1-S2: Integrate evidence, reports, optional memory and metrics; route: parent; commit: pending.
- [ ] T6 S1-S2: Integrate skills, CLI, MCP, remaining content and attribution; route: parent; commit: pending.
- [ ] T7 S1-S2: Verify complete coverage and existing workflows; route: parent; commit: pending.

## Log
- L1: Gentle querido quiero que agregues todo lo que tiene el fodler @Claude-BugHuner es decir las features y novedades que tiene ese repo lo agregues al ai-bug-bounty-hunter
- L2: User selected “Integrar todo (recomendado)”: “Buscar paridad completa y adaptar las capacidades al proyecto existente, preservando sus flujos y datos.”
- L3: Existing unrelated dirty changes were present before integration; preserve them. Source and destination have different scope and storage models. Source code is MIT and content is CC BY 4.0; preserve applicable attribution. Forecast exceeds 400 authored lines; reviewable local work units planned.
- L4: Preliminary inventory in odd/claude-bughunter-inventory.md enumerates 84 skills and 15 commands; individual dispositions and third-party licensing remain unresolved, so T1 remains open.
- L5: Added offline read-only scope proposal and scope-guard regression tests. Independent risk-item-2 verification identified eligibility and overlap classification problems; corrected test-first. Recheck passed 4 proposal tests and 3 scope guard tests, with no remaining issue identified in bounded recheck. Source-format compatibility and runtime network isolation remain unverified. Full tools suite rerunning after correction; T2 remains in progress.
