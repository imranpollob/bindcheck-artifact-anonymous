# L035 (Shielder) harness
Wiring:
- Snapshot lacks generated files (Deposit/NewAccount/WithdrawVerifier.sol, Poseidon2T8Assembly.sol). `prep.sh [target|target-fixed]` copies contracts into src/ and adds: mock `Halo2Verifier` libraries (accept iff keccak(publicInputs) registered in oracle at 0xBEEF; proof bytes ignored) and a keccak stub for Poseidon2. Tree roots are therefore not real Poseidon roots.
- Setup only: oracle in allow-all mode for one newAccountNative so a Merkle root exists; then restricted to the honest vector.
- Honest statement: depositERC20 by Alice (amount 1000, old nullifier 11, note 22, salt 33, mac 44, current root). Vector layout is variant-specific (fixed adds msg.sender) via VARIANT=fixed.
- Honest effect = delta vector of (ETH, token balances of Alice/Bob/Carol/Shielder; leaf count; nullifier flags) obtained by simulating the honest call in a snapshot and reverting.
- Fuzz actions: depositERC20 (mask bits choose honest vs fuzzed per public arg; sender among 3 funded+approved actors), newAccountERC20, depositNative, withdrawERC20.
- Invariant: any call that doesn't revert and changes state has delta == honest delta (common/Template.sol).
Deviations: OZ contracts/upgradeable v5.0.2 tags (package.json '=5.0.2'); forge-std HEAD instead of v1.8.1 (test lib only). Poseidon and verifiers are mocks.
