// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;
import "forge-std/Test.sol";
import {Handler} from "../../Handler.sol";
import {TestTeller} from "../harnesses/TestTeller.sol";
import {IJoinSplitVerifier} from "../../interfaces/IJoinSplitVerifier.sol";
import {PoseidonDeployer} from "../utils/PoseidonDeployer.sol";
import {TestSubtreeUpdateVerifier} from "../harnesses/TestSubtreeUpdateVerifier.sol";
import "../../libs/Types.sol";
// (a) out of the box: deploy Teller + Handler as the project's own tests do, fuzz every external function of both, generic property only (no panic / no property).
contract RejectJS is IJoinSplitVerifier {
    function verifyProof(uint256[8] memory, uint256[] memory) external pure override returns (bool) { return false; }
    function batchVerifyProofs(uint256[8][] memory, uint256[][] memory) external pure override returns (bool) { return false; }
}
contract OOTB is Test, PoseidonDeployer {
    function setUp() public {
        deployPoseidons(); deployPoseidonExts();
        TestTeller teller = new TestTeller(); Handler handler = new Handler();
        TestSubtreeUpdateVerifier sv = new TestSubtreeUpdateVerifier();
        teller.initialize("NocturneTeller", "v1", address(handler), address(new RejectJS()), address(_poseidonExtT7));
        handler.initialize(address(sv), address(0x111)); handler.setTeller(address(teller));
        targetContract(address(teller)); targetContract(address(handler));
    }
    function invariant_generic_noPanic() public pure {}
}
