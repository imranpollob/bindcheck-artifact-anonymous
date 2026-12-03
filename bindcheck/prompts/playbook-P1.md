# Playbook P1: Unbound effect (who / how much / what is caller-chosen)
Shapes seen in confirmed findings:
- **Payout to msg.sender / caller-supplied recipient.** The proof is checked, then tokens, a bond, a fee, a reward or a mint go
  to `msg.sender` or an argument that is not a public input. A front-runner copies the proof and gets the payout.
  Check: is the recipient a public input? Is `msg.sender` hashed into the statement?
- **Prover reward / bond / fee to the submitter.** A permissionless prove/claim/fulfill function pays the bond, reward,
  fee or refund to `msg.sender` (or records `msg.sender` as the beneficiary), and the statement does not contain the
  prover/beneficiary address. Anyone who sees the proof in the mempool can submit it first and collect. This is binding
  even when "paying the submitter" looks like intended design. It is not binding only if the beneficiary is in the
  statement, the function is restricted to a fixed role, or the effect gives the submitter nothing of value.
- **Registration bound to msg.sender only.** The proof proves knowledge of a key or credential, and the contract stores it
  under `msg.sender`. Anyone replaying the proof registers the victim's key or credential to their own account.
- **Relayer / fee / slippage / pool / route parameters outside the proof.** A swap or withdraw takes `fee`, `relayer`,
  `minOut`, `pool`, `deadline` or `path` from calldata. The proof covers only the note or nullifier. A relayer or
  front-runner sets the fee to the whole amount or routes through a pool they control.
- **Effect amount filled in after verification.** The contract computes or overwrites the credited amount (for example a
  swap output) after the proof checked a placeholder, so the proof's limits apply to a value that is not the one credited.
- **Stored value not fixed by the statement.** The contract stores a root, header hash, data commitment, block height or
  message body that the guest/circuit outputs **without constraining it**: copied from program input or witness and
  never checked against the verified data. Look inside the guest for values that are committed straight from inputs
  (`let h = input.height; commit(h)`) next to verification logic that never compares them.
- **Extra outputs not covered.** The consumer stores N commitments/notes while the proof or input hash covers fewer
  (array length not tied to the proof, hash preimage omitting elements).
- **Unconstrained tail/region of a public array.** The consumer parses more of a public array than the circuit constrains.
- **Credential/identity hash supplied separately.** The contract acts on a caller-supplied identifier (credential hash,
  account index, owner) that is never tied to the corresponding public output.
- **Beneficiary authenticated only by its own signature.** The payee or prover of a proven result is accepted because
  it signed the request or claim digests (or because it is `msg.sender`), but the proved statement does not name it.
  Anyone who sees a valid proof can sign the same digests with their own key and collect. Report at the verification
  function that accepts the signature in place of a statement binding.
- **Proof does not name the action it pays for.** A spend, credit or authorization proof whose public values include no
  recipient, intent, call hash or sender can be attached to any action by whoever holds it. Report at the circuit or
  guest even when the consumer is not in the repository.
- **Payer or funder not in the statement.** A deposit, fund or pay function pulls tokens or value from `msg.sender` (or a
  caller-named account) after a proof that authorises a one-shot item (a nullifier, a note, an account or slot
  creation) and the statement does not name the payer. A copier who submits the observed proof first consumes the
  owner's item, makes the owner's own call revert, or attributes the funds to another party. Report at the function
  that takes the funds (confidence M); "the copier only loses its own money" does not clear it.
- **Missing context in the public values.** The journal or public-values blob omits a context item the consumer must
  rely on (source block anchor, inclusion or finality policy bit, domain, action). Report it at each consumer function
  that acts on the blob and at the validation wrapper.
