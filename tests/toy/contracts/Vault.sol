// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVerifier {
    function verifyProof(uint256[] calldata publicInputs, bytes calldata proof) external view returns (bool);
}

// Toy consumer used by the smoke test: the proof fixes the root and the nullifier but not the recipient or the amount.
contract Vault {
    IVerifier public immutable verifier;
    mapping(bytes32 => bool) public spent;

    constructor(IVerifier v) {
        verifier = v;
    }

    function withdraw(bytes calldata proof, bytes32 root, bytes32 nullifier, address payable to, uint256 amount) external {
        uint256[] memory pub = new uint256[](2);
        pub[0] = uint256(root);
        pub[1] = uint256(nullifier);
        require(verifier.verifyProof(pub, proof), "bad proof");
        require(!spent[nullifier], "spent");
        spent[nullifier] = true;
        to.transfer(amount);
    }
}
