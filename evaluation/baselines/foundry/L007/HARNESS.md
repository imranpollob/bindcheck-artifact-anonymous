# L007 / L020 harness (L007 vuln == L020 vuln snapshot; L007 fixed also run)
Wiring: AnonAadhaar + example AnonAadhaarVote over a mock Groth16 verifier accepting iff keccak(9 public inputs) == honest hash. Honest: Alice votes proposal 0 (seed 1234, nullifier 777, timestamp now, signal Alice, revealArray [1,0,560001,29]). Honest public-input vector is rebuilt in the harness (replicates consumer's layout; signalHash shift is variant-specific: >>8 vuln, >>3 fixed, via VARIANT=fixed).
Effect = (total votes, hasVoted flags, per-proposal count). Honest effect via snapshot-simulate-revert. Direct view check: AnonAadhaar.verifyAnonAadhaarProof returning true with args != honest args.
Fuzz: sender (3 actors), per-arg honest-or-fuzzed mask, proposalIndex, proof bytes.
Flavours: proposalOnly (proposalIndex is not in the statement => other warning), verifyDirect, otherDeviation.
Env: `prep.sh target|target-fixed`.
Deviation: forge-std HEAD only dependency (no OZ).
