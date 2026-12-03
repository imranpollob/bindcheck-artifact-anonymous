// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "forge-std/Test.sol";
import "../target/contracts/AttestData.sol";
// (a) out of the box: deploy consumer, let Foundry fuzz every external function; only generic checks (panic/revert on fail_on_revert).
contract OOTB is Test {
    DataAttestationSingle c;
    function setUp() public {
        uint[] memory sc = new uint[](1); sc[0] = 8;
        c = new DataAttestationSingle(address(0x1234), hex"", 18, sc, 0, address(this));
        targetContract(address(c));
    }
    function invariant_generic_noPanic() public pure {}
}
