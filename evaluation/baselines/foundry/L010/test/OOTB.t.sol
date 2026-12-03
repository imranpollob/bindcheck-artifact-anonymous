// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {BoundlessRouter} from "../src/router/BoundlessRouter.sol";
import {OnChainAssessor} from "../src/router/adapters/OnChainAssessor.sol";
// (a) out of the box: deploy router (proxy, admin = this) and the assessor, fuzz every external function, no properties, no registered classes.
contract OOTB is Test {
    function setUp() public {
        BoundlessRouter impl = new BoundlessRouter();
        BoundlessRouter r = BoundlessRouter(address(new ERC1967Proxy(address(impl), abi.encodeCall(BoundlessRouter.initialize, (address(this))))));
        string[] memory art = new string[](1); art[0] = "BoundlessRouter";
        targetInterface(FuzzInterface({addr: address(r), artifacts: art}));
        targetContract(address(new OnChainAssessor()));
    }
    function invariant_generic_noPanic() public pure {}
}
