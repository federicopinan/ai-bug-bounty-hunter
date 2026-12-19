---
name: meme-coin-audit
description: "Trigger: review an authorized token for security risks. Analyze supplied source and snapshots offline without transactions."
---

## Activation Contract

Review supplied EVM or Solana token source and authorized, already captured state.
Produce a bounded list of control risks, evidence and unknowns, not investment advice.
Do not connect to networks, transact, or alter deployed contracts.

## Hard Rules

- Restrict work to assets and techniques covered by the engagement or program.
- No exfiltration, data extraction, or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service or destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop if scope or safety is unclear.
- Do not install tools, contact third-party services, or pivot to other hosts.

## Inventory and authority

- Identify token program, source revision, network and snapshot time from supplied material.
- Missing verified source or state limits confidence; it is not proof of a scam.
- Trace mint, freeze, update, close and upgrade authorities and their delegation paths.
- Compare all mint paths with supply caps and access control, including inherited code.
- Inspect renounce overrides, secondary administrators and proxy upgrade permissions.
- Retained authority is a centralization risk, not automatically a vulnerability.
- Check program-specific exclusions and legitimate governance controls.

## Token behavior

- Trace `_mint`, balance changes, mint authority and any supply cap.
- Review `blacklist`, `tradingEnabled`, max transaction and transfer restrictions.
- Compare buy, transfer and sell logic for address-specific exceptions.
- Inspect fee setters, bounds, exemptions and whether changes can bypass limits.
- Review liquidity migration, emergency withdrawal, pair and router setters.
- Inspect bonding curve reserves, mutable parameters and graduation logic.
- Check auto-swap slippage protection, rebase behavior and pool assumptions.
- For Token-2022, review transfer hooks and permanent delegate authority and behavior.
- Check metadata mutability and whether transfer or freeze controls are revocable.

## Liquidity and snapshot limitations

- From supplied snapshots, compare holder concentration while excluding pools and burns.
- Review liquidity lock owner, expiry, shortening rights and actual locker implementation.
- Distinguish claimed locks from verified evidence; stale snapshots cannot prove current state.
- Review upgradeability and privileged roles alongside multisig and timelock controls.
- Thresholds, age, anonymous operators or low liquidity alone do not establish fraud.
- Missing source or state is an explicit uncertainty, not proof of safety or compromise.
- Source-pattern matches are leads; inspect reachability, permissions and complete call paths.

## Validation

Check the asset and technique against program scope with `tools/scripts/scope-guard.py`.
Use supplied source and synthetic, isolated test evidence only; never perform live trades.
Preserve minimally necessary, redacted evidence under the program folder.
Describe preconditions and controls; do not equate a privileged capability with exploitation.
Use `tools/scripts/build-report.py` only for reproducible, evidence-backed findings.
