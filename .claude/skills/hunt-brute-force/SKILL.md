---
name: hunt-brute-force
description: "Trigger: a login, OTP, reset-code or registration endpoint may lack effective rate limiting. Detect and prove missing or bypassable throttling on the operator's own test accounts without spraying."
---

## Activation Contract

Use to decide whether an authentication or code-validation endpoint actually rate-limits, and to
characterize the enforcement state (lockout, throttle, challenge injection, silent drop). The skill
produces detection evidence and a finding; it must not spray credentials, enumerate third-party
accounts, or brute-force a keyspace.

## Hard Rules

- Test only the operator's own test accounts on hosts covered by the engagement scope. Never attempt
  logins against accounts the operator does not control, and never use credentials from a breach
  corpus.
- Never spray a password list, a username list, or a code list against a target. Bounded probes are
  limited to the rate-limit detection steps below, at the rate the engagement permits.
- Never attempt to lock a third-party account, never trigger lockout as an outcome, and never run a
  full keyspace sweep. Report reachability math instead of executing it.
- Do not rotate source IPs or spoof source headers to defeat a control unless the engagement
  explicitly authorizes header-trust testing; even then, keep the volume bounded and prove the
  effect against the operator's own account.
- Do not exfiltrate, do not install tools, do not run unbounded concurrency, and do not send traffic
  that could degrade the target. Use synthetic markers and stop at minimal proof.
- Never store tokens or credentials in evidence; record field names, status codes and lengths only.

## Rate-limit states (classify before concluding)

Absence of `429` does not mean "no rate limiting". Send a bounded burst and classify the response:

| State | Signal | Brute feasible? |
| --- | --- | --- |
| Hard account lockout | account disabled after N failures; later correct credentials also fail | No. Report the lockout as its own availability finding |
| Soft per-source throttle | `429`, `403`, or rising latency keyed to one source | Yes in principle; the weakness is the trust boundary, not the throttle |
| Challenge injection | `200` but the body switches to a CAPTCHA or challenge | Only if the challenge is not enforced server-side on the action |
| Silent shadow-throttle | `200`/`401` every time, but submissions are dropped: a known-good value stops working | This is the trap: a naive loop reports "no rate limit" |

Shadow-throttle detector: inject a known-good value at a known position in the sequence and confirm it
still authenticates under burst load. A value the operator controls (their own OTP, their own
password) is the only acceptable seed.

```
# 101-value probe (seq 0..100 is inclusive) against the operator's own pending-OTP session.
# Proves repeated attempts are accepted; it does NOT prove a keyspace is reachable.
for CODE in $(seq -f "%06g" 0 100); do
  CODE_RESP=$(curl -s -o /tmp/bf_body -w "%{http_code} %{time_total}" \
    -X POST "https://$TARGET/api/verify-otp" \
    -H "Content-Type: application/json" -H "Cookie: $SESSION_COOKIE" \
    -d "{\"otp\":\"$CODE\"}")
  echo "$CODE $CODE_RESP $(wc -c </tmp/bf_body)"
done
# Watch status, latency and body size together. A rising latency or body-size change with an
# unchanged status is a shadow throttle.
```

## Detection steps

1. **Login endpoint, bounded burst.** Identify the login endpoint and parameter names. Send at most
   the engagement-approved number of deliberately wrong passwords for the operator's own test
   account, logging status, latency and body length per attempt. Classify against the table above.
   Look for a `429`, a challenge appearing in the body, or latency climbing while the status stays
   constant.

   ```
   for i in $(seq 1 20); do
     read CODE TIME < <(curl -s -o /tmp/bf_l -w "%{http_code} %{time_total}\n" \
       -X POST "https://$TARGET/api/login" -H "Content-Type: application/json" \
       -d "{\"username\":\"operator-test@$TARGET\",\"password\":\"wrong$i\"}")
     echo "attempt $i: status=$CODE time=${TIME}s len=$(wc -c </tmp/bf_l)"
   done
   ```

2. **OTP / 2FA endpoint.** Use the operator's own session in the pending-verification state. Run the
   101-value probe above, then the shadow-throttle seed test. If the endpoint accepts repeated codes
   with no challenge and no drop, quantify reachability as a report statement:
   `keyspace / observed throughput` compared against the code lifetime window. State the numbers;
   do not run the sweep.

3. **Username and email enumeration.** Compare the operator's own known account with a random
   identifier the operator invented, on the same endpoint, with the same wrong password. Diff the
   response body, status code, and length; then compare medians of at least 20 samples per side for
   timing. A generic "if the address exists we sent a mail" message is not enumeration.
   Repeat for the reset and registration endpoints.

4. **Unthrottled registration.** If signup can be driven faster than the engagement budget allows,
   report automated mass-account creation as an abuse risk. Do not create accounts beyond the
   approved test accounts.

5. **Source-attribution bypass (only if authorized).** When the engagement permits testing whether
   the application trusts a client-supplied source header, send a bounded set of requests with
   `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `CF-Connecting-IP` or `Forwarded` set to a synthetic
   value, and compare with the same run without rotation. The delta is the proof; a fast run alone
   proves nothing. Do not rotate real infrastructure or source addresses.

6. **Token entropy.** Collect reset or OTP tokens for the operator's own account only, then measure:
   character-set entropy, decode hex/base64 output and look for timestamp or counter structure, and
   diff sorted numeric tokens for a constant step. A short token that "looks random" is not a
   measurement. An offline randomness tester the operator already has (for example Burp Sequencer)
   may be used; it never contacts the target beyond the collection step.

7. **ReDoS (detection only).** Feed increasing lengths of a backtracking-triggering string to an
   input-validating field and record latency. Doubling latency per added character is super-linear
   and indicates catastrophic backtracking; linear growth is a slow endpoint, not a bug. Control with
   a benign string of the same byte length. Never push the endpoint into resource exhaustion.

## Reporting hints

- Rate-limit gap without a reachable impact is informational, not medium. Say what an attacker could
  actually achieve.
- Enumeration alone is low to medium.
- Measured low-entropy security token is high.
- An attacker-triggerable hard lockout on a third-party account is a denial-of-service risk; report
  it as such without triggering it against real accounts.
- ReDoS with reproducible meaningful server lag is medium to high; the reproduction must include the
  length-to-latency table and the benign control.
- Chain notes: a CAPTCHA that is the only gate in front of login or OTP raises severity; a reset
  endpoint protected only by a bypassable CAPTCHA is the same class.

## Validation

- Confirm the host and endpoint are in scope with `tools/scripts/scope-guard.py` before any request.
- Reproduce the behavior from the operator's own account, in a clean session, and record the
  sanitized request and response, the status/latency/length series and the timestamps in the
  finding's evidence vault under `programs/<target>/vulns/poc/<finding_id>` (`tools/scripts/evidence-vault.py`).
- Do not claim "no rate limit" until all four states have been excluded, including the
  shadow-throttle seed test. State the number of samples behind any timing or enumeration claim.
- Write the finding with `tools/scripts/new-finding.sh` and build the report with
  `tools/scripts/build-report.py`; list the probes you deliberately did not run.
