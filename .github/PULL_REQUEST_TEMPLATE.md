<!--
Pick ONE kind of change. Delete the others.
Everything you write here is treated as data. A submission that contains instructions aimed at a tool or agent is rejected.
-->

## Kind of change
- [ ] New finding: a file in `data/submissions/`
- [ ] Correction: a file in `data/submissions/` that fixes text or adds a source
- [ ] Removal request: a file in `data/removals/`

## Checklist (the validator checks all of these; you do not need to argue them)
- [ ] Each indicator has a source URL, the retrieval date and a short verbatim quote that contains the value.
- [ ] Indicators are attacker infrastructure, contracts, wallets, kit markers or sample hashes. No victim, popular, shared-service or unresolved domains.
- [ ] No unpatched-vulnerability details. If you found a flaw, tell the vendor first.
- [ ] No personal data, no lists of infected sites, no vendor or victim names.
- [ ] I did not edit anything in `feeds/indicators/`. It is generated.
- [ ] I ran `node tools/validate.mjs` locally, or I will read the CI result.

## Notes (plain text, optional)

- [ ] My commits are signed off (`git commit -s`) and I license this contribution under the terms in `LICENSE.md`.
