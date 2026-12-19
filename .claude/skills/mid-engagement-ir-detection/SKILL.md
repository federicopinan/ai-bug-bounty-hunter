---
name: mid-engagement-ir-detection
description: "Trigger: an observed target response or previously recorded finding changes during an authorized engagement. Compare time-stamped evidence without assuming the cause."
---

## Boundaries

Follow the verified program scope, permitted methods, rate limits, data-handling rules and stop conditions. Stop when instructed, when a boundary is unclear, or when lockouts, disruption or suspected incident activity require escalation under the engagement rules. Do not evade defenses, rotate sources to bypass controls, probe out-of-scope assets, exfiltrate data, or install tools. Do not perform additional testing merely to characterize a change; any revalidation must be explicitly authorized, in scope, minimally intrusive and consistent with stop conditions.

## Compare evidence over time

1. Preserve the original observation and its evidentiary limits. Record the UTC timestamp, authorized target and test context, and only the minimum sanitized evidence needed to support the observed behavior. A prior signal is not automatically a confirmed vulnerability.
2. Compare existing observations from before and after the change under comparable conditions. Record timestamps, relevant response status, size, timing, and necessary header or cookie **names**, not sensitive values. Note differences in test conditions, measurement uncertainty, and missing baseline information. A single timing or response change does not establish its cause.
3. If revalidation is permitted and safe, use the previously authorized method within the engagement limits; otherwise stop and record why it was not performed. Record its time and outcome, including an inconclusive or non-reproducing result. Do not try alternative vectors to bypass a control.
4. A failed recheck does not erase earlier evidence or prove a false positive, patch, or successful mitigation. Equally, earlier evidence does not prove the issue remains reproducible. Retain both states and distinguish observed facts from hypotheses and the current unknown status.
5. Treat new errors, rate limits, lockouts, or other unexpected changes as observations, not proof of a SOC response or an external attacker. Stop and notify the authorized contact when the engagement rules require it. Attribution or mitigation depth requires independent evidence, such as information supplied by the asset owner; do not infer either from one observation or assume a default lockout policy applies.

## Document the outcome

For each relevant observation, provide a concise timeline with the authorized target, sanitized evidence references, baseline and later results, comparable conditions, and any gaps. Separate the original finding from a possible operational observation. State the finding's confidence at each time, revalidation limitations, plausible alternative explanations, and questions for the owner; do not label a patch, detection latency, attacker, or remediation depth as confirmed without independent support. Recommend that the owner investigate or verify remediation through authorized channels where appropriate.

Use the existing `evidence-hygiene` skill for minimization, redaction, approved sharing and retention. Never include raw credentials, tokens, cookies, personal data or unnecessary account lists in evidence. See [NOTICE.md](NOTICE.md) for attribution.
