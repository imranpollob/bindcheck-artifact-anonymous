// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
import "forge-std/Test.sol";
import {AnonAadhaar} from "../src/AnonAadhaar.sol";
import {AnonAadhaarVote} from "../src/example/AnonAadhaarVote.sol";
import {IAnonAadhaarGroth16Verifier} from "../interfaces/IAnonAadhaarGroth16Verifier.sol";
contract AlwaysTrue is IAnonAadhaarGroth16Verifier { function verifyProof(uint[2] calldata, uint[2][2] calldata, uint[2] calldata, uint[9] calldata) external pure returns (bool) { return true; } }
// (a) out of the box: deploy consumers, fuzz all functions, no properties. Verifier = generic always-true stand-in (no honest statement exists in (a)).
contract OOTB is Test {
    function setUp() public {
        AnonAadhaar aa = new AnonAadhaar(address(new AlwaysTrue()), 1);
        string[] memory ps = new string[](1); ps[0] = "a";
        targetContract(address(aa)); targetContract(address(new AnonAadhaarVote("q", ps, address(aa))));
    }
    function invariant_generic_noPanic() public pure {}
}
