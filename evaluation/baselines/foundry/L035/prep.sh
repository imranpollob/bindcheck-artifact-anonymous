#!/bin/sh
# copy snapshot contracts into src/ and add mocks for generated files (verifiers, Poseidon2) missing from the snapshot
set -e
cd "$(dirname "$0")"
W=${1:-target}
rm -rf src && mkdir src && cp $W/contracts/*.sol src/
for v in Deposit NewAccount Withdraw; do cat > src/${v}Verifier.sol <<EOS
// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
// MOCK: accepts iff keccak(public inputs) is the honest-vector hash registered in the oracle at 0xBEEF (proof bytes ignored)
library Halo2Verifier {
    function verifyProof(bytes calldata, uint256[] calldata inst) external view returns (bool) {
        (bool ok, bytes memory r) = address(0xBEEF).staticcall(abi.encode(keccak256(abi.encode(inst))));
        return ok && r.length == 32 && abi.decode(r, (bool));
    }
}
EOS
done
cat > src/Poseidon2T8Assembly.sol <<EOS
// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
// STUB hash (keccak mod BN254 order): tree roots only need to be deterministic for this baseline
library Poseidon2T8Assembly {
    function hash(uint256[7] memory x) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(x))) % 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    }
}
EOS
