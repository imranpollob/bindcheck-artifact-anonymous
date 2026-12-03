# Playbook P5: Interface mismatch
- The consumer builds `input[]` in a different order or count than the circuit's public signal order (Circom: outputs
  first, then public inputs in declaration order). Compare index by index.
- Endianness or packing differences (bytes32 split into limbs, u64 big- vs little-endian), `abi.encode` vs
  `abi.encodePacked`, or a struct field order that differs between the guest's committed struct and the contract's
  `abi.decode` tuple.
- Hash-to-field truncation that differs between contract and circuit (e.g. `sha256 >> 3` versus taking the low 253 bits).
- Enum or variant collapse that makes **two different meanings accept as one**. If the mismatch only causes reverts, it
  is not binding (fails closed).
- **Order-independent aggregation with positional pairing.** Per-item claims are folded into one committed root with
  sorted pairs or another commutative operation, while the consumer pairs each item with positional data (request i,
  recipient i, label i). A permutation of the items keeps the root, so the proof no longer fixes which item belongs to
  which position. Report at the consumer function that pairs them (and the aggregation helper).
- **Lossy comparison.** The consumer compares a proven value with another value through a lossy transform (masking or
  truncating bits instead of a field reduction, a short hash, a narrowing cast): values that differ only in the
  dropped part compare equal. Report at the helper that implements the transform and at the consumer that compares.
