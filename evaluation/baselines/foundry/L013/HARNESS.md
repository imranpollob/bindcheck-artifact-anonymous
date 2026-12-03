# L013 / L039 / L040 harness (shared: all three items snapshot the same AttestData.sol, md5 identical)
Wiring: DataAttestationSingle deployed over a settable `DataSource`; `MockVerifier.verifyProof(bytes,uint256[])` accepts iff instances mod BN254-order == honest vector `[5*256]`; proof bytes ignored. One honest call in setUp. Fuzzed actions: set data (1/2 values), verify with std ABI / raw bytes / non-canonical instance offset, updateAccountCalls, arbitrary msg.sender.
Invariant (template): after any call that returns true, effect snapshot (data read by consumer, admin, instanceOffset) == honest snapshot.
Only DataAttestationSingle is wired (DataAttestationMulti, checkKzgCommits path in Multi not wired).
(a) OOTB: consumer deployed, all functions fuzzed, no properties (test/OOTB.t.sol).
