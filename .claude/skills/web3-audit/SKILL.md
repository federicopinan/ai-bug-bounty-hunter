---
name: web3-audit
description: "Trigger: review an authorized smart contract or DeFi protocol. Analyze supplied source and isolated evidence offline."
---

## Activation Contract

Review supplied Solidity, Rust or other contract source and authorized state snapshots.
Produce hypotheses with control analysis, evidence and explicit unknowns.
Do not connect to chains, submit transactions, or execute network-fork tests.

## Hard Rules

- Restrict work to assets and techniques covered by the engagement or program.
- No exfiltration, data extraction, or third-party callbacks.
- No credential capture beyond the operator's own test accounts.
- No denial-of-service or destructive or state-changing actions without explicit permission.
- Use synthetic markers and minimum necessary proof; stop if scope or safety is unclear.
- Do not install tools, contact third-party services, or pivot to other hosts.
- Use only synthetic accounts and local isolated test evidence, not real user assets.

## Establish context

- Record source revision, deployed version if supplied, chain, snapshot time and scope.
- Read relevant prior audit exclusions and changes; an audit is not proof of safety.
- Trace trust boundaries, authorized roles, upgrades, external dependencies and assets.
- Compare sibling functions, modifiers and the complete call graph, not a grep hit alone.
- TVL, audit count and bounty size affect prioritization, not whether a bug exists.

## Ten review classes

1. **Accounting:** trace `totalSupply`, `totalShares`, `totalAssets`, debt and rewards.
   Compare normal, exceptional and early-return paths for invariant preservation.
2. **Access control:** distinguish existence, ownership and approval checks.
   Compare sibling modifiers and initialization guards; trace inherited authorization.
3. **Incomplete paths:** compare deposit/mint and withdraw/redeem plus create/update/cancel.
   Check partial fills, refunds, validation and reversal of every associated state change.
4. **Boundaries:** test equality at epochs and deadlines, loop bounds and zero values.
   Check rounding direction, precision loss and exact-balance operations.
5. **Oracles:** assess freshness, positive prices, decimals, confidence and fallback paths.
   Review spot-price dependencies, liquidity and TWAP assumptions without fixed safe thresholds.
6. **ERC4626:** inspect share conversion, empty-vault rounding, virtual offsets and donations.
   Compare share transfers with associated lock, stake and redemption accounting.
7. **Reentrancy:** trace checks, effects and interactions across functions and contracts.
   Include hooks and read-only callbacks; a guard on one function may not protect siblings.
8. **Flash-loan assumptions:** check whether same-transaction liquidity changes affect pricing,
   collateral, governance or accounting; characterize required capital and controls.
9. **Signature replay:** check nonce consumption, deadline, chain ID and contract domain.
   Review signer validation and cross-chain or cross-delegation replay assumptions.
10. **Proxy upgrades:** compare storage layouts, initialization and implementation locking.
    Trace upgrade authorization and user-controlled `delegatecall` destinations.

## Additional protocol-specific checks

- Inspect EIP-1153 transient storage across calls and transaction boundaries.
- Review EIP-7702 delegation and signature-domain assumptions.
- Review ERC-4337 paymaster sponsorship limits and sender validation.
- For bridges, compare proof domains, replay protection and state on both sides.
- For liquid staking, assess depeg and loss assumptions in pricing and liquidation.
- Privileged authority alone is not proof of a vulnerability; apply program rules.
- A code pattern or theoretical scenario is a lead until preconditions and impact are shown.

## Validation

Check the asset and technique with `tools/scripts/scope-guard.py` against program scope.
Use only supplied source and synthetic, isolated local evidence; do not fork a live network.
Specify setup, invariant, expected and observed outcomes and relevant mitigation controls.
Keep minimum necessary redacted evidence under the program folder.
Use `tools/scripts/build-report.py` for reproducible findings with justified impact.
