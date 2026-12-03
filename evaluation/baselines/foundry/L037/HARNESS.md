# L037 (Groth16EpochVerifier, hard negative)
Same sources as L016 (`target_src/`). Subclass `Exposed` reads `epochVkRegistry`. Honest statement: owner registers VK (2,2,2). Fuzzed: caller (owner/others), key triple, IC sources, constants, icLen (mutated args only from non-owners; owner always honest, since owner governance is the trusted path per GT). Effect = VK info for (2,2,2),(3,3,3).
Result: 10,000 runs x 32 calls, 60 s, no violation (expected). Same OZ deviation as L016.
