// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "forge-std/Test.sol";
import {BoundlessMarketTest} from "./BoundlessMarket.t.sol";
// (a) out of the box: project's own deployment (mock verifier + set verifier) from its test setUp; fuzz every external function of the market; no properties.
contract OOTBMarket is BoundlessMarketTest {
    function setUp() public override { super.setUp(); string[] memory a = new string[](1); a[0] = "BoundlessMarket"; targetInterface(FuzzInterface({addr: address(boundlessMarket), artifacts: a})); }
    function invariant_generic_noPanic() public pure {}
}
