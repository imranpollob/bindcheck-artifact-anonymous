// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
import "forge-std/Test.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import { Shielder } from "../src/Shielder.sol";
// (a) out of the box: deploy behind proxy, unpause, fuzz every external selector, no properties, mock verifier rejects everything unless matching oracle (none registered).
contract OOTB is Test {
    Shielder s;
    function setUp() public {
        Shielder impl = new Shielder();
        s = Shielder(address(new ERC1967Proxy(address(impl), abi.encodeCall(Shielder.initialize, (address(this), 1, 2, false)))));
        s.unpause();
        vm.etch(address(0xBEEF), hex"60006000f3"); // verifier oracle stub (returns empty => verifiers reject)
        string[] memory art = new string[](1); art[0] = "Shielder";
        targetInterface(FuzzInterface({addr: address(s), artifacts: art}));
    }
    function invariant_generic_noPanic() public pure {}
}
