---
name: hunt-clickjacking
description: "Trigger: clickjacking, UI redressing, framing, X-Frame-Options, CSP frame-ancestors, or a sensitive page embeddable in an iframe. Detect frameable pages and prove the redressed action in a real browser; missing headers alone are not a finding."
---

## Activation Contract

Use when a page in scope can potentially be framed by another origin and a victim could be tricked into performing a sensitive action through that frame. Produce a confirmed finding only when the page actually renders cross-site and a state-changing action survives the framed context; never report clickjacking from header absence alone.

## Hard Rules

- Test only hosts, paths and accounts covered by the engagement. Confirm the host with `tools/scripts/scope-guard.py` before each request.
- Demonstrate impact with your own test account and a reversible action. Never transfer funds, never change another user's credentials, never disable a real user's second factor.
- Keep any proof-of-concept page local to your machine. Do not publish it, host it on a third-party service, or embed any third-party origin in it.
- No denial-of-service, no bulk or automated clicking, no state-changing action that is not required for the proof.
- Minimum necessary proof: the response headers, the local proof-of-concept file, and a screenshot of the overlay. Stop as soon as the sensitive action is shown to be frame-reachable.
- Use only tooling already present on the machine. Do not install browsers, drivers or extensions from this workspace.

## Vulnerability Model

Clickjacking (UI redressing) lets another origin load the target page inside a transparent iframe. The victim sees a decoy UI and clicks the hidden target UI beneath it. No script on the target is required, so WAF and script-based filters do not apply.

Highest-value targets, in order:

1. Login and authentication pages — forced login with attacker-controlled credentials.
2. Money transfer, checkout and "confirm payment" controls.
3. Account settings: email change, password change, two-factor disablement.
4. OAuth or social-login "authorize application" confirmation dialogs.
5. Administrative actions: delete, role change, promotion.

## Protection Mechanisms

```
X-Frame-Options: DENY            # blocks all framing
X-Frame-Options: SAMEORIGIN      # allows same-origin frames only
Content-Security-Policy: frame-ancestors 'none'   # equivalent of DENY
Content-Security-Policy: frame-ancestors 'self'    # equivalent of SAMEORIGIN
```

If either header is present and restrictive, the page is protected against framing and the class is closed for that page. `frame-ancestors` is the stronger control; a permissive value such as `*` or an explicit partner domain is not protection against a third-party origin.

## Detection Steps

### Step 1 — Header screening

```
curl -sI https://target.example/account/transfer | grep -iE 'x-frame-options|content-security-policy'
```

Both headers absent makes the page a candidate. This is a screening signal only.

### Step 2 — Prove framing and action survival

Load the page inside a local proof-of-concept page and confirm all three conditions:

```
<!doctype html>
<h1>Local frame-reachability check</h1>
<iframe src="https://target.example/account/transfer"
        style="opacity:0.1;position:absolute;top:0;left:0;width:1000px;height:800px"></iframe>
```

- The page renders inside the iframe. Frame-busting JavaScript (`if (top !== self)`) or a `Sec-Fetch-Dest` based check blanks or redirects it; that closes the class.
- The victim's authenticated state carries into the frame. A session cookie with `SameSite=Lax` or `SameSite=Strict` is not sent on a cross-site framed navigation, so the framed action fails even though the page renders.
- The framed page exposes a state-changing action, not a read-only view.

Confirm the action with a reversible one, for example toggling a notification preference on your own account, and restore the original value afterwards.

### Step 3 — DOM-sink check

If the page frames but no static action is reachable, check for client-side framing guards and for actions enabled by a click handler bound to hidden elements. Record the guard if it exists; a guard is a mitigation, not a fix.

## False Positives

- Public, read-only pages without frame protection are informational at most: there is no sensitive action to redress.
- JSON, image and API endpoints are not clickjacking targets.
- Missing headers with no working frame proof are a hardening observation, not a vulnerability.
- A page that renders framed but whose cookies are `SameSite=Strict` is not exploitable through a third-party frame.

## Validation

Proof for a report:

1. The target page rendered inside a cross-origin iframe in a real browser, in a local proof-of-concept file.
2. A sensitive state-changing action was reachable by a framed click while authenticated with your own test session, and the cross-site cookie context survived.
3. A screenshot of the overlay and the response headers.

Store the raw evidence under `programs/<target>/vulns/<finding-slug>/` using `tools/scripts/evidence-vault.py`, confirm the host is in scope with `tools/scripts/scope-guard.py`, and draft the report with `tools/scripts/build-report.py`. Report the frameability of the specific sensitive page, the exact missing or permissive header, and the action that survived the framed context.

## References

Attribution and source-license caveat: [NOTICE.md](NOTICE.md).
