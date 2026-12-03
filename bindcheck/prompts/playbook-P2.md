# Playbook P2: Context binding (which state / chain / domain / policy)
- **Starting state not checked.** A light client, bridge or rollup proof proves `prev -> new`. The contract takes the
  starting head/root/header from the caller, or from a record that was never validated, and does not require it to equal
  its own trusted stored value. Also: the circuit takes the trusted header as a public input but never links the
  verified chain to it.
- **Stored is not the same as validated.** When the consumer checks the proof against a stored record (batch header,
  committed batch hash, registered root), find where that record was **written**. If it was written from caller input
  (a sequencer/committer submits a header containing its own prev root, parent hash, height or anchor) and nobody checked
  that field against the previous trusted state at write time, then the proof is bound to an unvalidated claim. Report P2.
  **A later check does not save it:** if some effect is gated on the proof *before* the later check runs (a challenge or
  dispute is resolved, a deposit or bond is paid or slashed, a message is relayed, a record is marked proven), that effect
  already acted on the unvalidated value. Finalization-time validation protects finalization only.
- **Caller-selected context vs committed context.** The proof commits its own starting point (prev head/header/root),
  but the consumer looks up or overwrites state at a caller-supplied key and never requires the committed start to equal
  that key's stored value. Both "stored values were verified earlier" and "the function is role-gated" do not fix this
  when the update is applied relative to the wrong starting point.
- **Prior state in a dispute game.** A challenge or validity proof is checked against a batch's own claimed previous
  state root, which was never tied to the previous batch's post-state.
- **Domain / key authority not tied.** An email or signature proof checks a DKIM-style key against a domain or key
  registry entry chosen by the caller, not the domain of the claimed sender. Any registered domain's key then
  "authenticates" any sender.
- **Chain / environment not committed.** A zkVM proof of EVM state pins a block hash but not the chain ID or spec, or a
  logs-only / no-call mode skips the anchor checks, so the proof can be produced against another chain or block.
- **Committed time or context not validated.** The guest commits the timestamp or collateral version it checked
  against, but the contract never compares it to `block.timestamp` or its own config, so stale proofs pass.
- **Interchangeable statements.** Two entry points share a verifier/vkey and the statement has no domain separator, so a
  proof for one action is accepted by the other.
