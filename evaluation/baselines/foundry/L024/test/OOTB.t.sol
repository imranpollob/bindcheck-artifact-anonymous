// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IdentityVerificationHubImplV2} from "../src/IdentityVerificationHubImplV2.sol";
// (a) out of the box: hub behind proxy, no registries/verifiers/configs, fuzz every external function, no properties.
contract OOTB is Test {
    function setUp() public {
        address hub = address(new ERC1967Proxy(address(new IdentityVerificationHubImplV2()), abi.encodeCall(IdentityVerificationHubImplV2.initialize, ())));
        string[] memory art = new string[](1); art[0] = "IdentityVerificationHubImplV2";
        targetInterface(FuzzInterface({addr: hub, artifacts: art}));
    }
    function invariant_generic_noPanic() public pure {}
}
