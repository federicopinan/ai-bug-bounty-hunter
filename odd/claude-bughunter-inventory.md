# Claude-BugHunter integration inventory

T1 covers S1–S2. Snapshot of files in sibling `Claude-BugHunter/`; this is a planning inventory, not evidence of implemented parity. Reproduce the enumerations from the workspace parent with `find Claude-BugHunter/skills -name SKILL.md -type f | sort`, `find Claude-BugHunter/commands -name '*.md' -type f | sort`, and `find Claude-BugHunter/engine Claude-BugHunter/cbh Claude-BugHunter/mcp Claude-BugHunter/eval Claude-BugHunter/research Claude-BugHunter/tests -type f | sort`. Counts observed: 84 skills and 15 commands. All dispositions below are pending evaluation/adaptation, not completed work.

## Functional components and proposed dispositions

| Source | Capability | Disposition / compatibility question |
|---|---|---|
| `Claude-BugHunter/engine/scope.py`, `cbh/scope_import.py` | Allow/deny rules and program scope import | T2: reconcile with destination `tools/scripts/scope-guard.py` and `programs/<target>/scope.json`; preserve deny-by-default, action restrictions and existing policy/data. Imported path exclusions may need manual review (`docs/cbh-cli.md`); do not silently widen scope. |
| `Claude-BugHunter/engine/state.py` | Engagement state, evidence, logs and resume | T2/T4: map to existing `programs/` and vault layout without overwriting existing state; define safe migration/adapter and interruption behavior. |
| `Claude-BugHunter/engine/recon.py`, `engine/osint.py` | Service/tech probing, JS endpoint and redacted secret discovery, parameter enumeration; optional OSINT | T3: adapt to `tools/scripts/recon.sh`, gate every network action with destination policy; external tools and redirect behavior need verification. OSINT subdomain enumeration is not the documented default engine flow. |
| `Claude-BugHunter/engine/skill_map.py`, `cbh/data/skill_index.json` | Class-to-skill routing and packaged catalog | T3/T6: reconcile live skill locations, index generation and destination registry; prevent stale or missing references. |
| `Claude-BugHunter/engine/engine.py`, `engine/agent.py`, `engine/closure.py`, `engine/verifier.py` | Phase orchestration, agent execution, closure and verification | T4: preserve default map-first/opt-in hunting, read-only/intrusive controls, scope, validation and resume; resolve Claude-specific runtime and concurrency assumptions. |
| `Claude-BugHunter/engine/memory.py`, `engine/attack_metrics.py` | Opt-in cross-engagement ledger and generic metrics | T5: retain explicit opt-in for reads and writes, isolate target data, test rotation and target-free metric filtering; do not touch existing user data during tests. |
| `Claude-BugHunter/cbh/cli.py`, `scripts/cbh.py`, `docs/cbh-cli.md`, `docs/recon-manifest.schema.json` | `cbh` recon, surface, classify, triage, report and scope import; recon manifest | T3–T6: map CLI interfaces and manifest to destination workflow; preserve existing commands and report/evidence formats, test public behavior. |
| `Claude-BugHunter/mcp/hackerone/server.py`, `mcp/hackerone/README.md`, `engine/burp-mcp.json.example` | HackerOne server and optional Burp MCP | T6: compare existing destination integrations and permissions; verify tool contracts and credential handling without exposing credentials. Do not overwrite existing config. |
| `Claude-BugHunter/commands/`, `skills/` | Slash workflows and skill content | T6: catalog below; adapt invocation and references to existing harnesses and policy. Do not assume names or behavior are interchangeable. |
| `Claude-BugHunter/research/reports/` | Harvest, classify, draft, citation verification and coverage scripts | T6/T7: assess data provenance, network dependencies, licensing and reproducible citation checks before transferring content. |
| `Claude-BugHunter/eval/`, `docs/verification/` | Evaluation harnesses, benchmark inputs, verification notes and lab apps | T7: select safe local/offline checks; external labs, services and model-backed evaluations require separate environment and authorization. Historical claims are not current parity evidence. |
| `Claude-BugHunter/scripts/install*`, `scripts/hunt.*`, `scripts/setup_harness_mcp.py` | Installers, workspace scaffold and MCP setup | T6: compare behavior, avoid copying installer side effects or overwriting home/configuration; preserve destination scaffold. |
| `Claude-BugHunter/scripts/gen_skill_catalog.py`, `gen_skill_index.py`, `lint_skills.py`, `check_doc_counts.py`, `refresh-cve-index.py`, `scan_identifiers.py`, `gen_star_history.py` | Catalog/index generation, validation, CVE refresh, privacy scanning and presentation | T6/T7: assess each for applicable destination paths, write/network effects and reproducibility before use. |
| `Claude-BugHunter/.claude-plugin/`, `assets/`, `docs/`, root `README.md`, `INSTALL.md`, `USAGE.md`, `SECURITY.md`, `ENGAGEMENTS.md`, `CHANGELOG.md`, `CONTRIBUTING.md` | Plugin metadata, visuals, documentation and operational guidance | T6: assess each for useful integration, branding and attribution; archive/omit only after explicit coverage accounting, not as a claim of parity. |

## Skills (84)

Each name below resolves to `Claude-BugHunter/skills/<name>/SKILL.md`; disposition for **each** is T6: review, adapt or explicitly mark unresolved with justification, preserving references and attribution. Existing destination skills may overlap; no equivalence has been established.

- Core and methodology: `bb-local-toolkit`, `bb-methodology`, `bug-bounty`, `bugcrowd-reporting`, `evidence-hygiene`, `exploit-completion`, `offensive-osint`, `osint-methodology`, `recon-scope-triage`, `redteam-mindset`, `redteam-report-template`, `report-writing`, `security-arsenal`, `triage-validation`, `web2-recon`, `web3-audit`.
- Platforms and specialized pipelines: `apk-redteam-pipeline`, `cloud-iam-deep`, `enterprise-vpn-attack`, `ios-redteam-pipeline`, `m365-entra-attack`, `meme-coin-audit`, `mid-engagement-ir-detection`, `okta-attack`, `supply-chain-attack-recon`, `vmware-vcenter-attack`.
- Hunt skills: `hunt-api-misconfig`, `hunt-aspnet`, `hunt-ato`, `hunt-auth-bypass`, `hunt-brute-force`, `hunt-business-logic`, `hunt-cache-poison`, `hunt-captcha-bypass`, `hunt-cicd`, `hunt-clickjacking`, `hunt-cloud-misconfig`, `hunt-cors`, `hunt-csrf`, `hunt-deserialization`, `hunt-dispatch`, `hunt-dom`, `hunt-exceptional-conditions`, `hunt-file-upload`, `hunt-fintech-graphql`, `hunt-forgot-password`, `hunt-graphql`, `hunt-grpc`, `hunt-host-header`, `hunt-html-injection`, `hunt-http-smuggling`, `hunt-idor`, `hunt-jwt-crypto`, `hunt-k8s`, `hunt-laravel`, `hunt-ldap`, `hunt-lfi`, `hunt-llm-ai`, `hunt-mfa-bypass`, `hunt-misc`, `hunt-nextjs`, `hunt-nodejs`, `hunt-nosqli`, `hunt-ntlm-info`, `hunt-oauth`, `hunt-open-redirect`, `hunt-race-condition`, `hunt-rag-vector`, `hunt-rce`, `hunt-saml`, `hunt-session`, `hunt-shadow-api`, `hunt-sharepoint`, `hunt-source-leak`, `hunt-spa-api`, `hunt-springboot`, `hunt-sqli`, `hunt-ssrf`, `hunt-ssti`, `hunt-subdomain`, `hunt-tls-network`, `hunt-websocket`, `hunt-xss`, `hunt-xxe`.

`Claude-BugHunter/skills/offensive-osint/references/` and `scripts/` are companion content, including `scripts/assets/FONT-LICENSE.txt`; `osint-methodology/README.md` is also a companion. Preserve or rewrite references when relocating. `Claude-BugHunter/README.md` says iOS is out of scope while an `ios-redteam-pipeline` skill exists: resolve actual intended coverage rather than assuming either is authoritative.

## Commands (15)

Each resolves to `Claude-BugHunter/commands/<name>.md`; T6 disposition for each is adaptation or unresolved pending public-interface and safety tests:

- `autopilot` — orchestrated loop; `chain` — finding chains; `hunt` — dispatcher; `intel` — CVE/report intelligence.
- `memory-gc` — ledger inspection/rotation; `pickup` — prior hunt resume; `remember` — opt-in notes.
- `recon` — discovery pipeline; `scope` — preflight; `surface` — ranked manifest; `triage` — quick gate; `validate` — full validation; `report` — submission draft.
- `token-scan` — token risk review; `web3-audit` — smart-contract audit.

Command descriptions and engine implementations are separate interfaces; e.g. source `commands/autopilot.md` describes checkpoint modes while `engine/README.md` describes map-first opt-in hunt. Verify actual routing and defaults before unifying them.

## Licensing and reference ambiguities

- `Claude-BugHunter/LICENSE` identifies MIT copyright Sachin Sharma; `LICENSE-CONTENT`, `NOTICE` and `README.md` describe code as MIT and documentation/skill content as CC BY 4.0. Preserve applicable license text, attribution, links and change notices when adapting, and investigate mixed files.
- `Claude-BugHunter/docs/credits.md` instead says original content is MIT and identifies 8 vendored foundation skills and 12 vendored commands as upstream MIT; `NOTICE` says community skills are not redistributed. This conflicts with the credits' vendoring statement and the content-license description. Verify provenance and actual upstream licenses per item before redistribution; do not assume one blanket license. Community contributions and report-derived material need source-specific review.
- `Claude-BugHunter/skills/offensive-osint/scripts/assets/FONT-LICENSE.txt` covers a bundled font separately. `docs/disclosed-reports/` and `research/reports/` cite external public material; public availability alone is not proof of reuse rights. Check attribution, URLs, license and derivative-content permissions.
- `README.md` identifies external Claude-OSINT and claims shared skills are re-exported; `engine/README.md` points to it for subdomain enumeration. The sibling project's completeness and external dependencies are unverified. Skill/command relative paths, MCP integrations, harness-specific paths and generated indexes need reference validation after any relocation.

## Regression and integration sequence

1. T2: specify an adapter for scope and engagement storage first; exercise deny-wins/default-deny, malformed inputs, path exclusions, policy actions, redirects and no-overwrite behavior against disposable state.
2. T3: integrate recon and skill mapping behind that guard; test manifest schema, redirects and out-of-scope rejection, optional tooling absence, classification and index consistency.
3. T4: integrate dispatch, hunt/validation and resume; test read-only defaults, explicit intrusive opt-in, current scope at validation, worker failures, restart and persistence.
4. T5: map evidence and reports to the existing vault; test integrity, redaction, strict report completeness, optional memory gates, ledger rotation and metrics privacy.
5. T6: reconcile every named skill/command, CLI, MCP, companion file and attribution; verify links, harness discovery and existing commands. Resolve license conflicts before redistribution.
6. T7: run appropriate offline source `engine/test_*.py`, `tests/test_*.py`, `research/reports/test_*.py`, and destination `tools/tests/test_*.py` suites plus focused integration/contract checks. Inspect each test's side effects/dependencies before running. Source `eval/` can require services or external systems; no live target or external evaluation is implied. Verify each inventory disposition and compare observable existing flows/data, not just file presence.

No tests or integrations were run to establish parity during this inventory. The destination documents `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -v` in `ai-bug-bounty-hunter/README.md`; execution is deferred to an authorized integration/verification unit.
