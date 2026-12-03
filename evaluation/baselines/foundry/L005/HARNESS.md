# L005 (Linea ZkEvmV2, hard negative)
Copy of snapshot `contracts/contracts` in `target/`; UUPS-free: ERC1967Proxy + `initialize` (impl constructor disables initializers). MockPlonk verifier: learns the honest public-input hash in a snapshot, then (after revert) is pinned to accept iff input[0] == honest; proof bytes ignored. Honest call = operator `finalizeBlocks` of one block. Fuzzed: caller (operator/admin/other), block root, timestamp, tx bytes, parent root, proofType (each honest-or-fuzzed via mask). Effect = (currentL2BlockNumber, currentTimestamp, stateRoot[1]).
Control tests: honest accepted (1 accepted call); mutated root rejected.
Result: 10,000 runs x 32 calls, 69 s, no violation (expected: hard negative).
Deviation: OZ-upgradeable 4.9.2 and forge-std taken from `../L015/target/lib` (snapshot has no node_modules; package.json asks ^4.8.3).
