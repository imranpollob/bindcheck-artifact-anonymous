// SPDX-License-Identifier: MIT
pragma solidity ^0.8.17;
import "forge-std/Test.sol";
import {EffectTemplate} from "../../../common/Template.sol";
import {Handler} from "../../Handler.sol";
import {TestTeller} from "../harnesses/TestTeller.sol";
import {IJoinSplitVerifier} from "../../interfaces/IJoinSplitVerifier.sol";
import {PoseidonDeployer} from "../utils/PoseidonDeployer.sol";
import {TestSubtreeUpdateVerifier} from "../harnesses/TestSubtreeUpdateVerifier.sol";
import {SimpleERC20Token} from "../tokens/SimpleERC20Token.sol";
import {AssetUtils} from "../../libs/AssetUtils.sol";
import {OperationUtils} from "../../libs/OperationUtils.sol";
import "../../libs/Types.sol";

// Mock verifier: accepts iff every PI vector's hash is registered as honest; proof bytes ignored. Empty batch => true (vacuous).
contract MockJSVerifier is IJoinSplitVerifier {
    mapping(bytes32 => bool) public honest;
    function add(bytes32 h) external { honest[h] = true; }
    function verifyProof(uint256[8] memory, uint256[] memory pis) external view override returns (bool) { return honest[keccak256(abi.encode(pis))]; }
    function batchVerifyProofs(uint256[8][] memory, uint256[][] memory pis) external view override returns (bool) {
        for (uint i; i < pis.length; i++) if (!honest[keccak256(abi.encode(pis[i]))]) return false; return true;
    }
}
contract PiHelper {   // exposes the project's own PI construction
    function pisOf(Operation[] calldata ops, uint256[] memory digests) external pure returns (uint256[][] memory) {
        (, uint256[][] memory p) = OperationUtils.extractJoinSplitProofsAndPis(ops, digests); return p;
    }
}

contract Handler_ is EffectTemplate, PoseidonDeployer {
    TestTeller teller; Handler handler; MockJSVerifier ver; SimpleERC20Token tok; PiHelper piH;
    address constant ALICE = address(1); address constant BOB = address(2); address constant BUNDLER = address(3);
    address constant MAL = address(0x666); address constant MAL2 = address(0x667); address constant DEPSRC = address(4);
    bool public hitSender; bool public hitDropJS; bool public hitOther;
    address[5] ext = [ALICE, BOB, BUNDLER, MAL, MAL2];
    uint256 constant AMT = 50_000_000; uint256 constant ROOT = 0x1234abcd;

    constructor() {
        deployPoseidons(); deployPoseidonExts();
        teller = new TestTeller(); handler = new Handler(); ver = new MockJSVerifier(); piH = new PiHelper();
        TestSubtreeUpdateVerifier sv = new TestSubtreeUpdateVerifier();
        teller.initialize("NocturneTeller", "v1", address(handler), address(ver), address(_poseidonExtT7));
        handler.initialize(address(sv), address(0x111)); handler.setTeller(address(teller));
        teller.setDepositSourcePermission(DEPSRC, true); handler.setSubtreeBatchFillerPermission(address(this), true);
        tok = new SimpleERC20Token();
        deal(address(tok), address(handler), 1000);   // handler float (unit tests use 1); documented
        handler.setContractPermission(address(tok), true);
        handler.setContractMethodPermission(address(tok), tok.transfer.selector, true);
        // Alice's deposit (setup, not part of fuzzed statement)
        deal(address(tok), ALICE, AMT); vm.prank(ALICE); tok.transfer(DEPSRC, AMT);
        vm.startPrank(DEPSRC); tok.approve(address(teller), AMT);
        teller.depositFunds(Deposit({spender: ALICE, encodedAsset: AssetUtils.encodeAsset(AssetType.ERC20, address(tok), 0), value: AMT, depositAddr: CompressedStealthAddress(1, 2)}));
        vm.stopPrank();
        handler.fillBatchWithZeros(); handler.applySubtreeUpdate(ROOT, [uint256(1),1,1,1,1,1,1,1]);
        for (uint i; i < 5; i++) tracked.push(ext[i]);
        tracked.push(address(teller)); tracked.push(address(handler)); tokens.push(address(tok));

        // register honest PI vector computed by the project's own code, then learn honest effect via snapshot
        Operation[] memory ops = new Operation[](1); ops[0] = _honest();
        uint256[] memory dg = new uint256[](1); dg[0] = teller.computeDigest(ops[0]);
        uint256[][] memory pis = piH.pisOf(ops, dg);
        ver.add(keccak256(abi.encode(pis[0])));
        uint256 snap = vm.snapshotState(); int256[] memory b = _vec();
        vm.prank(BUNDLER, BUNDLER); teller.processBundle(Bundle({operations: ops}));
        int256[] memory hd = _sub(_vec(), b); vm.revertToState(snap); honestDelta = hd;
    }
    function _honest() internal view returns (Operation memory op) {
        PublicJoinSplit[] memory pj = new PublicJoinSplit[](1);
        EncryptedNote memory en = EncryptedNote(new bytes(181), new bytes(64));
        pj[0] = PublicJoinSplit({joinSplit: JoinSplit({commitmentTreeRoot: ROOT, nullifierA: 100, nullifierB: 101, newNoteACommitment: 5, newNoteBCommitment: 6, senderCommitment: 7, joinSplitInfoCommitment: 8, proof: [uint256(1),1,1,1,1,1,1,1], newNoteAEncrypted: en, newNoteBEncrypted: en}), assetIndex: 0, publicSpend: AMT});
        TrackedAsset[] memory ta = new TrackedAsset[](1); ta[0] = TrackedAsset(AssetUtils.encodeAsset(AssetType.ERC20, address(tok), 0), 0);
        Action[] memory ac = new Action[](1);
        ac[0] = Action(address(tok), abi.encodeWithSelector(tok.transfer.selector, BOB, AMT / 2));
        op = Operation({pubJoinSplits: pj, confJoinSplits: new JoinSplit[](0), refundAddr: CompressedStealthAddress(1, 2), trackedAssets: ta, actions: ac,
            encodedGasAsset: AssetUtils.encodeAsset(AssetType.ERC20, address(tok), 0), gasAssetRefundThreshold: 0, executionGasLimit: 500_000, gasPrice: 1, deadline: block.timestamp + 1000, atomicActions: false});
    }
    function _extra() internal view override returns (uint256[] memory e) {
        e = new uint256[](3); e[0] = handler.totalCount(); e[1] = handler._nullifierSet(100) ? 1 : 0; e[2] = handler._nullifierSet(101) ? 1 : 0;
    }
    // fuzz action: process a bundle = honest op with fuzz-chosen mutations (mask bit set = mutate that field); sender/tx.origin any of 5 EOAs
    function processBundle(uint8 snd, uint8 mut, uint8 actKind, uint8 toIdx, uint256 amt, uint256 gp, uint256 h1, uint256 h2, bytes calldata raw) external {
        Operation memory op = _honest();
        if (mut & 1 != 0) op.pubJoinSplits = new PublicJoinSplit[](0);                    // drop join-splits
        if (mut & 2 != 0) op.refundAddr = CompressedStealthAddress(h1, h2);
        if (mut & 4 != 0) op.gasPrice = gp % 5;
        if (actKind % 3 == 1) op.actions[0].encodedFunction = abi.encodeWithSelector(tok.transfer.selector, ext[toIdx % 5], amt % 1001);
        else if (actKind % 3 == 2) op.actions[0].encodedFunction = raw;
        if (mut & 8 != 0) op.actions = new Action[](0);
        Operation[] memory ops = new Operation[](1); ops[0] = op;
        address s = ext[snd % 5]; int256[] memory b = _vec(); vm.prank(s, s);
        try teller.processBundle(Bundle({operations: ops})) {
            bool dev = _judge(b, "processBundle");
            if (dev) { if (mut & 1 != 0) hitDropJS = true; else if (mut == 0 && actKind % 3 == 0 && snd % 5 != 2) hitSender = true; else hitOther = true; }
        } catch {}
    }
}
contract InvariantTest is Test {
    Handler_ h;
    function setUp() public { h = new Handler_(); targetContract(address(h)); }
    function invariant_generic_noAcceptedDeviation() public view { assertFalse(h.violated(), h.why()); }
    function invariant_flavor_senderOnly() public view { assertFalse(h.hitSender(), "honest bundle accepted from non-honest sender with different effect"); }
    function invariant_flavor_noJoinSplitOp() public view { assertFalse(h.hitDropJS(), "op with join-splits dropped accepted with different effect"); }
}
