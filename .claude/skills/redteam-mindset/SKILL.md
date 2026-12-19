---
name: redteam-mindset
description: "Trigger: red team, adversary emulation, assume breach, defended target, or a finding that fails revalidation. Guide scoped testing, evidence and coverage without bypassing engagement limits."
---

## Activation Contract

Use for an authorized red-team engagement to prioritize access and impact, investigate defensive changes, and maintain evidence. Apply the engagement's actual objectives; do not assume bug bounty or assessment findings are irrelevant.

## Hard Rules

- Verify the authorized assets, methods, window, rate and concurrency limits, credential-attack caps, data handling and stop conditions before testing. A general engagement mode does not expand scope. Ask the operator when authorization or a consequential boundary is unclear.
- Honor user stop instructions, program rules, lockout and error thresholds, and rate limits immediately. Treat CAPTCHA, WAF, access blocks and other defenses as boundaries; use an alternative only when expressly permitted by the rules of engagement. Never rotate identities or infrastructure to evade limits.
- Minimize impact and evidence: use synthetic markers and controlled accounts where possible; stop accessing data once the minimum necessary proof is obtained. Do not exfiltrate data or run unattended extraction.
- Use only authorized tools and infrastructure; do not install tools, contact third-party services, pivot to other hosts, or run state-changing, credential or disruptive tests without the required permission. Do not assume a related application or vendor service is in scope.

## Decision Gates

| Situation | Action |
| --- | --- |
| Defense, rate limit or kill threshold reached | Stop the affected activity; record the response and follow the agreed escalation procedure. |
| Initial finding fails revalidation | Preserve original artifacts, compare timestamps and response behavior, and report both observations; do not assert a fix, SOC action or false positive without evidence. |
| Shared infrastructure or similar applications | Record a hypothesis; test only independently authorized siblings within the remaining budget. Recommend a class-level fix only when evidence supports it. |
| No dedicated technique or tooling | Use available approved methods or document the gap; do not assume other skills exist or install software automatically. |
| One signal or contradictory results | Use an independent, low-impact cross-check when authorized; otherwise report uncertainty and limitations rather than claiming confirmation. |

## Execution Steps

1. Record the objectives, verified scope, test window, source IPs, permitted methods, budgets, critical-finding notification and evidence-handling rules. Identify the access paths and impact that matter to the engagement.
2. Prioritize in-scope surfaces and relevant classes by objective and risk. Inspect permitted discovery material, application routes, APIs, client code, mobile and identity surfaces where relevant; distinguish leads from verified findings. Track untested coverage rather than claiming completeness.
3. Capture timestamped, sanitized request/response evidence and appropriate controls before rechecking. Compare status, body, headers, cookies and timing; preserve both original and later observations. Record a potential mitigation or detection as an observation, not an established cause.
4. Cross-check findings with distinct evidence where safe and authorized. Stop at minimal proof; classify affected data accurately and document impact without assuming a chain succeeds. Preserve a structured journal without credentials or unnecessary sensitive data.
5. Review the journal, tested and untested surfaces, sibling hypotheses, defensive changes, and tooling gaps. Preserve permitted evidence according to retention rules and stop at the engagement boundary or user request.

## Output Contract

Report each finding with evidence, scope, impact, confidence, limitations and remediation; distinguish confirmed issues from leads and observations. Include coverage gaps, blocked tests, any stop condition and remaining risks.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
