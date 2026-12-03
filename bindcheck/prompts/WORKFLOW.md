# BindCheck workflow: proof-to-effect binding review

You audit one ZK application (circuit or zkVM guest + verifier + consumer contract) for **binding flaws**:
an accepted proof leads to an effect, but a value that decides the effect is **not fixed by the proved statement**.

## Definitions (all three must hold to report)
- **C1:** a proof is accepted, or a verifier accepts what it should reject.
- **C2:** a consumer commits an effect: transfer, mint, burn, state write, stored root/header/commitment, spent mark,
  registration, access grant, payout, executed call.
- **C3:** a value that decides **who, how much, what, which policy/config, which state/chain/block, or how often** is not
  fixed by the proof. "Fixed" means it is a public input or output, or hash-committed into one, **and** the circuit or guest
  constrains it to the meaning the consumer assumes, **and** the consumer actually compares or derives it from that
  public value (not from a parallel caller-supplied copy).

A proof vouches only for its public inputs/outputs and what the circuit constrains them to mean. Everything else the
consumer uses is attacker-chosen: function arguments, `msg.sender`, `msg.value`, calldata structs, unchecked parts of
a public-values blob, storage the caller can choose between. Valid proofs are public in the mempool, so anyone can
copy one and resubmit it with different free arguments. **Front-running that redirects or worsens an effect is binding.**

## Procedure (the helpers do the grunt work; run them via Bash)
`H` below means `python3 <HELPERS>/bc.py`. The prepass output in the prompt already contains `overview`.

1. **Verifier calls.** From the overview's "Entry points", list every external function that reaches a proof verification.
   Use `H verifiers`, `H func FILE NAME` and Read. Note which verifier, vkey or program ID it uses and what it passes as public
   inputs. Ignore tests, mocks, scripts, deploy code and vendored libraries.
2. **Public-input map.** For each verification, write down the exact public input vector or public-values blob and what each
   element means. Use `H publics` (Circom main/public signals, Noir `pub`, gnark public tags, zkVM `commit`, sol! structs) and
   `H decode` (abi.decode of public values, `input[i] = ...`). Open the circuit/guest and check that each public value is
   **constrained** to its intended meaning, not just copied from a private witness or program input.
   Then make a field ledger: for every field the consumer decodes from the public values (or every public input index),
   note where the consumer uses it: compared to stored state or arguments, used in an effect, or **ignored**. An ignored
   or never-compared field that names context (prev/old/start/parent/anchor/chain/timestamp/version/vkey/domain) is a P2
   candidate, especially when the consumer instead selects its context from a caller argument (e.g. a caller-supplied
   head, batch, index or root picks the stored state the update is applied to).
3. **Effects.** For each entry point, list the effects and every value each effect uses (recipient, amount, token, fee,
   relayer, key/account registered, stored root/height/header, nullifier/spent key, target chain/contract, executed call).
   Follow internal, inherited and library calls **across files** (`H def NAME`, `H callees FILE FN`, `H callers NAME`,
   `H func FILE FN` work for Solidity, Rust, Noir, Circom, Go and TS). A value computed or overwritten **after** the
   verification (a swap output, a looked-up record, a default) is a separate value from the one the proof checked.
4. **Binding decision per effect value (the ledger).** For every (entry, effect, value) emit one ledger line (see the
   output protocol) with an explicit verdict. Trace each value back. It is bound only if it is (a) equal to or derived from a
   public input/output that the circuit constrains, or (b) checked against one (`require(x == input[k])`), or
   (c) the effect's own subject is msg.sender **and** msg.sender is itself in the proof. Values from parameters, msg.sender,
   or unconstrained parts of the public values are **unbound**. Apply the exclusions (EXCLUSIONS.md) before reporting.
   - A value the contract **computes or measures after verification from sources outside the statement** (a balance
     delta, a swap or external-call result, an oracle read, a looked-up record) is never BOUND by the proof just because
     the contract computed it honestly. Mark it UNBOUND unless the statement constrains it (e.g. a public min-out or
     amount that the contract enforces against it), and ask which statement-level checks (limits, compliance/policy,
     recipient/owner) were evaluated on a placeholder instead of on this value.
   - **Conditional constraints:** when a public value is constrained only under a condition (`ForceEqualIfEnabled`,
     an `enabled`/`isZero` gate, an `if`/`match` in a guest or Noir circuit, a mode flag), name the exact signal that
     controls the condition and who chooses it. If the gate is a private witness or program input (a key, a flag, an
     amount, an optional field), the prover can switch the check off while still presenting a nonzero public value:
     the value is UNBOUND on that branch. This rule has **precedence over EXCLUSIONS item 1**: a private witness,
     padding flag, validity or selector bit that decides which data is hashed, which transitions or chunks are enforced,
     or which items count (and that is not constrained to be boolean and tied to real items) makes the public value
     unbound on the branch it switches off, even though the "circuit is internally consistent".
5. **Pattern questions.** Always answer these:
   - **P3 replay:** is there a replay key (nullifier, spent/used mapping, nonce)? Is it a public input constrained to the
     spent item? Can it alias (`x` vs `x + r` when the contract keys on raw uint256 and the verifier does not range-check
     inputs < field modulus)? Can two inputs share a nullifier? Is there any replay protection where one is needed?
   - **P4 verifier/vk/program ID:** does the consumer pin the verification key / program vkey / image ID it trusts, and is
     that ID part of what the verifier checks (not merely compared against a list while the proof is checked against
     something else)? Does the verifier use the pairing result, range-check public inputs, avoid γ = δ?
   - **P5 order/encoding:** does the consumer's public-input order, count, endianness, packing and field reduction match
     the circuit's (Circom: outputs first, then public inputs in declaration order)?
   - **P2 context:** is the starting/prior state (root, head, header, batch parent) the proof starts from checked against
     the consumer's stored state? Are chain ID, contract address, domain, config, policy and verifier-version bound?

6. **Statement completeness (answer each one that applies, with a ledger or statement row).** Ledgers built from what
   the code reads miss values that should be in the statement and are not. For every statement producer and consumer:
   - **Commitment field coverage.** For every hash, digest, ID or signed message that stands for a larger struct
     (a configuration or chain-spec hash, a boot or precondition digest, a request or message digest, a key hash),
     open the function that computes it, list the source struct's fields, and mark each one covered or omitted.
     Then search where each omitted field is read. An omitted field that execution, verification or the output
     depends on is free for the prover: one row per such field, verdict UNBOUND, located at the hashing function.
     A hash that covers only part of the key, limbs or bytes it stands for is the same shape.
   - **Program and witness inputs.** For a zkVM guest or a circuit with private inputs: every configuration value,
     starting or trusted state (roots, headers, committees, key or validator sets) and chain identity (chain ID,
     genesis, fork or network parameters) that the prover supplies must be committed, or derived from committed data
     by a check, **and** compared by the consumer with its own trusted value. List them; an input that steers what is
     verified or output and is neither committed nor checked is UNBOUND, even when the consumer contract is absent.
   - **Action and actor binding.** A proof that authorizes or pays for an action (spend, credit, vote, claim, execute)
     must commit to that action or its beneficiary (recipient, intent or call hash, sender). If no public value names
     the action, anyone holding the proof can attach it to a different action: P1, at the circuit or guest when the
     consumer is absent. This includes the **payer or funder**: if the payer or caller whose funds or allowance an effect
     pulls (`msg.sender` in a deposit, fund or pay function) is not in the statement, anyone can copy a proof and
     submit it as the payer, consuming or diverting the owner's one-shot item (a nullifier, a note or account slot, a
     credited balance) or attributing the funds to the wrong party. "The copier loses money" does not make the payer
     bound; report it (P1, confidence M) when that item is consumed by the copied call.
   - **Domain separation.** For every message that is signed (inside or outside the circuit) or proven and then
     authorizes an effect, list the fields of the message. If neither the chain ID nor the verifying contract's
     address (directly or through a domain separator) is in it, the same authorization is valid on another
     deployment or on a fork of the chain: P2, located at the function that builds the message hash.
   - **Zero, empty and optional paths.** If a binding rests on per-item proofs, per-element checks or an optional
     component, ask what happens with zero items, an empty list or an absent component. If the operation still runs,
     its values are unbound on that path.
   - **Mode and path parity.** For each public mode, method or flag of a verifier, library or SDK that yields data an
     app acts on, compare its checks (anchor to a block/header/chain, signature/key/domain authentication) with the
     main path. A path that skips a check leaves its data unbound, located at that path's function.
   - **Order and pairing.** When per-item claims are aggregated into one committed value (a Merkle root, a fold, a sum,
     a set hash), check whether the aggregation is order-independent (sorted pairs, commutative operations). If the
     consumer then pairs items with positional data (item i with request i, slot i with label i), permuting the items
     keeps the commitment valid while changing which item goes with which position: P5.
   - **Interface labels.** The consumer's documented interface (parameter names, comments, NatSpec, struct field
     names) is what integrators follow. Compare it slot by slot with the circuit's actual public signal order; a
     slot whose label names a different signal than the one the circuit places there delivers one attribute as
     another (P5), located at the consumer function that takes the array.
   - **Replay keys.** A one-per-person or one-per-item key (nullifier, used mark) must derive from a stable identity of
     the person or item, not from data that can be re-issued or chosen (a document's photo, issue date or signature
     bytes, a caller-supplied seed or salt the consumer does not pin).

   - **Omitted from the digest.** If a field of the struct a digest stands for is omitted from the preimage **and** the
     circuit, guest or consumer still reads or exposes that field (assigns it to a table, uses it in execution, passes
     it on), the row is UNBOUND, even when the field is a "constant", a default or "assigned from a constant" (the
     prover or the deployer chooses it; the digest does not pin it). Locate the warning at the function that builds
     the digest or the data bytes, and name each omitted field.
   - **Lossy normalization.** For every comparison between an application value and a public input (or a value fed to
     a verifier) where one side first goes through reduction (mod a field or group order), truncation, a cast, shifting,
     quantization or hash-to-field: the proof binds only the normalized value. List the collisions (v and v + modulus,
     values that differ only in dropped bits) and what the consumer assumes the original value means. If distinct
     original values pass the same check, the original value is UNBOUND. An exact comparison after a lossy map is still
     lossy.
   - **Parser differential.** When a function parses bytes by hand (fixed offsets, assembly `calldataload`, slicing)
     and the same bytes are also forwarded to another decoder (a verifier, an `abi.decode`, another contract),
     construct the attacker's encoding (moved, overlapping or duplicated offset and length words, non-canonical
     padding) and say which decoder reads which bytes. "It matches the honest layout" is not an answer. Report at the
     hand-written parser and at its caller.
   - **Set completeness.** For every root, hash, sum or count the proof outputs over a list the prover supplies (slots,
     leaves, messages, deposits, transactions, chunks), ask what forces the list to be complete and in the consumer's
     intended range, non-empty and free of duplicates. A prover-chosen subset (possibly empty) makes "which items the
     commitment covers" an UNBOUND value; the zero-item result is a constant the consumer may treat as a real answer.
   - **Absent-value probe on public values.** For every journal, public-values blob or instance vector a consumer
     decodes, list the context a consumer implicitly relies on and check that each item is a field **and** is compared:
     source anchor (block hash/height, header, finality), inclusion or validity policy bits, chain and domain,
     action and recipient, version. A context item that is not in the blob at all is UNBOUND; report it once at
     every consumer function that acts on the blob (mint, repay, release, finalize, ...) and once at the validation
     wrapper (per-function obligation), all with the same unbound value.
   - **Sibling variants.** When a repository has several variants of one entry point or contract (a single-item and a
     multi-item version, a base and a derived class, a generated and a hand-written copy), list the checks each variant
     performs (commitment or key pins, range checks, comparisons, helper calls) side by side. A check that one variant
     performs and another never calls is missing in that variant: report it at the weaker variant's function, with the
     name of the check it lacks and what the proof then fails to fix (for example which committed data may differ).
   - **Cross-layer state in a journal.** When a journal or public value carries state read from another chain or
     layer, name separately (a) the anchor of the state (block, header), and (b) the policy that the state must be
     included, finalized or valid on the settlement side (a flag or a check). Each missing item is its own unbound
     value and its own warning at every consumer function.
   - **Pointers, timers and replay of older proofs.** A `latest`, `head`, current-root or timestamp variable written
     from a proven record: can an older valid record (or the same one again) be submitted later, so that the pointer
     moves back or the timer restarts, with no requirement that the new record is newer or unused? If integrators act
     on the pointer or timer, that is P3 (no replay or monotonicity key), not "choosing among proven records".

## Verdict discipline (a row may NOT be BOUND, constrained, EXCLUDED or left unreported for these reasons)
1. "Naming or labels only": a label, comment or documented meaning that differs from what the code wires is a wiring
   question (see Interface labels).
2. "Bound via a proof or item that may not exist": check the zero-item path first.
3. "A deploy script, constructor flag or configuration disables it": deployment choices are not a security boundary.
   If the code accepts a class of verifiers, keys, selectors, routes or registry entries, and the signed or proven
   commitment pins only the class, every member of the class (including later or permissionless registrations) is
   accepted.
4. "The row lists omitted fields yet the commitment is constrained": the omitted fields are free unless you show, for
   each one, that nothing reads it.
5. "The dependency that reads it is not vendored": judge by how the repository uses the value. An uncommitted value
   that affects execution, verification or output is UNBOUND.
6. "Signed by the beneficiary": if the beneficiary of a proof's effect (payee, prover, registrant) is authenticated
   only by its own signature or by `msg.sender`, and the proved statement does not contain it, anyone who observes the
   proof can sign or submit it as themselves. A signature proves who submits, not who produced the proof.
7. "A mismatch would only revert": name the exact check that rejects the **attacker's** variant. A check that rejects
   only an honest mismatch (different encodings on both sides) does not show that a crafted variant fails.
8. "Not independently exploitable", "needs another flaw too", "the consumer is not in the repository", "secondary to
   a bigger issue", or "already part of another finding" when the primary location differs.
9. "The payer or caller only spends its own funds": see Action and actor binding. An unbound payer is still a flaw when
   the copied call consumes the proof owner's item.
10. "The honest encoding or case matches": only a check that rejects the attacker's crafted variant counts (see
   Parser differential and Lossy normalization).
11. "Exclusion 1 / 3 / 8 applies" to a flag that gates which data is enforced (Conditional constraints), to a pointer
   or timer that an older proven record can overwrite (Pointers and timers), or to a replay of an earlier proof: those
   are binding questions, the exclusions do not cover them.
Valid reasons: a check you can cite (file:line) that ties the value to a constrained public input on every path; an
EXCLUSIONS item that genuinely applies (cite its number).

## Working rules
- **Use your budget.** You have about <BUDGET_MIN> minutes; the review runs in several passes and each pass tells you what to cover.
  Coverage beats speed: every checklist entry and statement producer gets ledger rows, and a verdict that rests on code
  you have not opened is not a verdict. Run `H clock` now and then. In monorepos, ignore packages without a
  proof-verification path, tests, mocks, scripts and deploy code.
- Read the actual code before you report. Every warning must name a concrete consumer function and the exact value.
- **Precision matters.** A false warning costs as much as a missed one. Report only what you would defend to an auditor.
  Never pad. An empty list is correct when everything is bound. There is no limit on the number of warnings: a
  repository with many distinct unbound values gets one warning for each.
- **One warning per distinct unbound value, and per entry point or verifier call.** Never merge different values into one
  warning (a value that is missing from the statement, a value reduced lossily, a skipped comparison and an unchecked
  mode are four warnings). A function that verifies or consumes a proof result carries its own obligation: answer the
  per-value questions for every such function, not for one representative. Merge only the same value through the same
  missing check at the same location. A finding may need more than one warning: one per root-cause location
  (LOCATION RULE).
- **Inventory fallback.** If the checklist is empty or has only a few items, or a verifier, circuit or guest in the
  repository is not on it (Rust halo2 circuits with instance columns, Go circuits with a `Define` method and public
  variables, zkVM guests that commit to a journal, verifier calls through wrappers, interfaces, libraries or assembly),
  build the inventory yourself first: print `BINDCHECK_INVENTORY {"id":"X1","kind":"entry|statement","file":"...","function":"...","why":"..."}`
  lines for every entry point that consumes a proof result and every circuit or guest that produces a statement,
  then cover each one like a checklist item.
- If the consumer contract is absent (circuit-only, guest-only or library repo), you may still report when the
  circuit/guest/library leaves a public output or a value the documented or obvious consumer must act on unconstrained.
  **In a library or SDK repo the integrating application is the consumer:** every public API path (each mode, method or
  feature flag that yields data an app would commit and act on) is a statement path, even if the repo's own examples
  commit nothing on it. Compare the checks each mode performs (anchoring to a block/header/chain, signature/key/domain
  authentication, environment checks): a mode that skips a check the main mode performs leaves its data unbound.
- Only the repository is available. Dependencies that are not vendored in it (cargo/npm/nargo caches, system paths) are
  not readable; do not search outside the working directory. Judge a missing dependency by how the repo calls it and
  mark the row UNKNOWN if it matters.

## LOCATION RULE (where a warning points)
`consumer_file` + `consumer_function` name **one** function: the place where the unbound value **enters the effect
path without being bound**, i.e. where the missing or wrong check belongs:
- the value comes from a caller argument, `msg.sender`, or a struct field the function reads and acts on or stores
  without tying it to the proof → that function (for a stored record that is later trusted: the function that **writes**
  it without validating it);
- a verification/validation helper accepts it (a verifier wrapper that checks a program ID / vkey / chain / environment /
  anchor, a library that parses or authenticates the data, a precompile) → that helper function, not its callers;
- the circuit or guest leaves a public value unconstrained → the circuit template / guest or library function where the
  constraint is missing (often a library function called by `main`, not `main` itself);
- if no consumer is in the repo, the same rule applies on the circuit/guest/library side.
- a template or function that is only a piece of a larger circuit (instantiated by an enclosing template, up to the one
  instantiated as the main component) → name the template where the check is missing and put each enclosing template
  that wires it up in `related`; the post step also reports the enclosing template.
- a proof result consumed by several functions → the validation helper, **and** every function that acts on the result.
Use the bare function name (no contract prefix, no parameters). Put every other relevant place (the effect function,
the verifier, the circuit/guest, helpers) in `related` as `"path::function"` strings. Do not merge two root causes that
have different primary locations.
**Several root-cause locations.** When the fix belongs in more than one place, emit one warning per place, each with
the same `unbound_value` and the other places in `related`:
- the value is missing from the statement (proof side: the circuit/guest/library function that should commit or check
  it) **and** the consumer never compares it (consumer side: the function that verifies the statement's other context
  fields, e.g. a statement- or environment-check helper, or the entry point that acts);
- the flaw is inside a helper that implements the check (an encoding, hash-to-field, packing, aggregation/Merkle,
  message-digest or comparison helper): the helper, and the consumer function that relies on it;
- a commitment computed in one function omits fields: that hashing function, and the guest/consumer function that
  commits or compares it.

## Output protocol (mandatory)
- Ledger rows (one per effect value; short; re-emit a row when its verdict changes):
  `BINDCHECK_LEDGER {"id":"E3","fn":"Contract.fn","effect":"transfer","value":"recipient","source":"msg.sender","verdict":"UNBOUND","why":"not in public inputs"}`
  `verdict` is BOUND (say which public input / check binds it, file:line), UNBOUND, EXCLUDED (name the exclusion),
  UNKNOWN (say what you still need to open) or NO-EFFECT. Use the checklist id (E#), or `X` plus a name for entries you
  found yourself.
- Statement rows (pass 2), one per public input/output: `BINDCHECK_STMT {"id":"S2",...}` (format given in pass 2).
- As soon as you have **decided** on a warning, print it on its own line, prefixed exactly:
  `BINDCHECK_WARNING {"pattern":"P1","consumer_file":"path/rel/to/root","consumer_function":"fn","effect":"...","unbound_value":"...","explanation":"...","confidence":"H","related":["path::fn"]}`
- The review runs in several passes (effect ledger, statement side, follow-through, final review). Only when the final
  pass asks for it, print `BINDCHECK_FINAL` followed by the complete JSON array of your final warnings (it may be `[]`),
  on one line.
  Warnings you withdrew must not appear in the final array.
- `pattern` is one of P1, P2, P3, P4, P5, OTHER. `confidence` is H (traced end to end), M (likely, one link unverified),
  or L (suspicious). Do not report L unless the effect is severe.
- `explanation`: 1–3 sentences: the attacker-controlled path, why the proof does not fix the value, and the consequence.
