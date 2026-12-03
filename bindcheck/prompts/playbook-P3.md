# Playbook P3: Replay (how often)
- **No replay key** where an effect must be one-shot (proof accepted twice, payout twice).
- **Nullifier not constrained** to the spent item: the circuit lets the prover choose the nullifier (e.g. a branch where
  the spend key is 0 skips the nullifier/commitment equality; the nullifier key is not derived from the private key).
- **Field aliasing:** the contract keys `spent[nullifier]` on the raw uint256, while the verifier reduces public inputs mod r
  (no `input < SNARK_SCALAR_FIELD` check), so `n` and `n + r` both verify as distinct keys.
- **Duplicate inputs:** two input nullifiers in one proof are not required to differ.
- **Wrong replay key:** the contract marks a different field than the one the proof binds, or checks one key and marks another.
- **Victim nullifier marking:** a caller can make the contract mark nullifiers that no proof covers (dummy slots, zero-value
  proofs carrying arbitrary nullifiers), burning other users' notes. This counts even though it is "only" a lock.
- **Pointer or timer regression.** A `head`, latest-root or timestamp variable is overwritten by any valid step proof and
  the function does not require the new record to be newer than the stored one (no monotonic slot or height, no used
  mark per record). Resubmitting an older valid proof moves the pointer back and restarts delay timers that other
  contracts read.
