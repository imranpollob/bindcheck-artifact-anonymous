# Playbook P4: Verifier invariants (integration level)
- Verifier returns `true` regardless of the pairing result, or ignores the `success` / return value of the precompile call.
- No `input[i] < r` range check in the verifier while the consumer treats raw values as distinct (see P3 aliasing).
- **Program ID / vkey / image ID not pinned:** the consumer accepts a caller-supplied vkey or image ID, or checks a
  claimed inner program ID against an allow-list while the aggregated proof never commits to that ID (the outer proof
  verifies any inner program).
- The verification key hash or ID omits fields, so a different circuit shares the ID.
- A gateway or router selects the verifier from caller input without binding the selection to the statement.
- Missing pairing check in a custom verifier path (it validates points but never runs the pairing).
- **Signed class instead of one verifier.** A signed or proven request names a verifier class, selector family or
  registry group, and the router accepts any entry of that class. Every entry, including entries added later or
  registered permissionlessly, then verifies for that request. Deployment flags that keep registration closed today do
  not change the code's acceptance rule. Report at the helper that matches the signed selector or class.
- **Zero proofs.** The operation's binding comes only from per-item proofs (each carries the operation digest) and an
  operation with zero items runs with no proof at all. Report at the function that verifies the item proofs.
