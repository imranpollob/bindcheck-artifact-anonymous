# Do NOT report these (hard negatives; check every candidate against this list)

1. **Circuit-internal soundness or policy bugs** (this item never applies to a private flag or witness that gates which
   data is hashed or which transitions are enforced: see conditional constraints) where every public value the
   consumer reads is still computed honestly:
   missing range or subgroup checks on private witnesses, conservation or limit math errors inside the circuit,
   zone/allow-list rules over private data, ineffective inequality checks, missing on-curve checks for private points,
   unconstrained circuit size parameters. The fix belongs in the circuit and the consumer's values are not "free".
   (Report only when the bug makes a **public value the consumer acts on** prover-chosen: an unconstrained public
   output, a nullifier/replay key, a stored root/header/height.) Not covered by this exclusion: a prover-supplied
   input (configuration, starting state, chain identity, a partly hashed struct) that is not committed and changes
   what the statement's public values mean; that is a binding question.
2. **Off-chain clients, watchers, provers, indexers and block producers** that skip checks, but cannot make the on-chain
   verifier accept a wrong statement.
3. **Choosing among already-proven candidates:** finalizing one of several fully proven transitions or reports,
   conflict-resolution or finality-gadget ordering, re-using an older state that the contract itself stored **as the output
   of an earlier verified proof**. Every field of the chosen record is proven. (Contrast: a record written from unverified
   caller input and never checked against the trusted chain of states is NOT covered by this exclusion.) Also NOT
   covered: a `latest`/`head`/current-state pointer or a timer that any older (or already used) proven record can overwrite
   again because the function has no newer-than or one-shot requirement, when other code acts on the pointer or timer.
4. **Fails closed:** mismatches that only make the verifier or consumer revert, reject or expire. No wrong value is accepted.
5. **Unused or ignored fields:** an unconstrained input that nothing downstream reads.
6. **Owner/admin trust:** effects callable only by a privileged role who could generate a fresh valid proof anyway, for
   example owner-only mint proof replay. Also: "owner can set any verifier", no timelock, compromised admin.
7. **Guest-side certificate/attestation hardening** (missing X.509 extension checks, CN instead of DN matching) when every
   certificate is still signed up to a root that the contract pins.
8. **Liveness / DoS only** (not an overwrite of a pointer or timer by an older proof, and not a payer or caller
   whose copied call consumes the proof owner's one-shot item): a user's own bad input blocks their own action; the system halts; metrics or streaks can be
   gamed by values that are themselves proven. Not liveness: an unvalidated value that lets a proof win a challenge, take
   a deposit or bond, or resolve a dispute before any later check runs (see the P2 "stored is not validated" rule). Exception: one party's proof consuming or blocking **another** party's state
   (marking a victim's nullifier spent) is binding (P3).
9. **Generic best-practice warnings** ("apps should add nullifiers / bind msg.sender") when the verifier already binds
   every argument the app acts on and no concrete consumer misuses it.
10. **Reentrancy, ordering, gas, events and code quality** when every value the effect uses is fixed by the proof.
11. **Signatures without a ZK proof** (plain ECDSA/EIP-712) unless the signature is checked inside the circuit or bound to the statement.
12. **Trusted setup** and ceremony issues.
13. **Defense-in-depth combinations** (e.g. two proof systems must both fail) and conflict-detection logic between proven records.

Before emitting a warning, state to yourself: the effect (C2), the exact unbound value (C3), the attacker's concrete
action keeping the proof valid (C1), and which exclusion could apply and why it does not.
