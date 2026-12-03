// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "forge-std/Test.sol";
import {BoundlessMarketTest} from "./BoundlessMarket.t.sol";
import {EffectTemplate} from "../../common/Template.sol";
import {Client} from "./clients/Client.sol";
import {ProofRequest} from "../src/types/ProofRequest.sol";
import {Fulfillment} from "../src/types/Fulfillment.sol";
import {AssessorReceipt} from "../src/types/AssessorReceipt.sol";
import {RequestId} from "../src/types/RequestId.sol";

// Wiring reuses the project's own test scaffolding (mock verifier + set verifier, clients, request/fill construction).
// Honest statement: provers P locks and fulfills a 2-request batch [R1 (client1), R2 (client2)] with journals [J1, J2].
contract FuzzMarket is BoundlessMarketTest, EffectTemplate {
    Client c1; Client c2; Client c3;
    bytes constant J1 = bytes("journal one"); bytes constant J2 = bytes("journal two");
    bytes32 honestLogs; bytes32 honestFlags;
    bool judged; // only the first accepted call is judged: the honest entitlement is defined relative to the initial state
    bool public hitPermute; bool public hitId; bool public hitOther;

    function init() external {
        c1 = getClient(1); c2 = getClient(2); c3 = getClient(3);
        ProofRequest memory r1 = c1.request(0); ProofRequest memory r2 = c2.request(0);
        bytes memory s1 = c1.sign(r1); bytes memory s2 = c2.sign(r2);
        vm.prank(testProverAddress); boundlessMarket.lockRequest(r1, s1);
        vm.prank(testProverAddress); boundlessMarket.lockRequest(r2, s2);
        tracked.push(c1.addr()); tracked.push(c2.addr()); tracked.push(c3.addr()); tracked.push(testProverAddress); tracked.push(address(boundlessMarket));
        uint snap = vm.snapshotState(); int256[] memory b = _vec();
        vm.recordLogs();
        (Fulfillment[] memory fills, AssessorReceipt memory rc) = _fills(r1, r2);
        vm.prank(testProverAddress); boundlessMarket.fulfillBatch(fills, rc);
        bytes32 hl = _logsHash(); bytes32 hf = _flags(r1.id, r2.id); int256[] memory hd = _sub(_vec(), b);
        vm.revertToState(snap);
        honestLogs = hl; honestFlags = hf; honestDelta = hd;
    }
    function _fills(ProofRequest memory r1, ProofRequest memory r2) internal returns (Fulfillment[] memory fills, AssessorReceipt memory rc) {
        ProofRequest[] memory rs = new ProofRequest[](2); rs[0] = r1; rs[1] = r2;
        bytes[] memory js = new bytes[](2); js[0] = J1; js[1] = J2;
        (fills, rc) = createFillsAndSubmitRoot(rs, js, testProverAddress);
    }
    function _flags(RequestId a, RequestId b) internal view returns (bytes32) { return keccak256(abi.encode(boundlessMarket.requestIsFulfilled(a), boundlessMarket.requestIsFulfilled(b))); }
    function _logsHash() internal returns (bytes32 h) {
        Vm.Log[] memory ls = vm.getRecordedLogs();
        for (uint i; i < ls.length; i++) if (ls[i].emitter == address(boundlessMarket)) h = keccak256(abi.encode(h, ls[i].topics, ls[i].data));
    }
    function _extra() internal view override returns (uint256[] memory e) {
        e = new uint256[](4); e[0] = boundlessMarket.balanceOf(c1.addr()); e[1] = boundlessMarket.balanceOf(c2.addr()); e[2] = boundlessMarket.balanceOf(c3.addr()); e[3] = boundlessMarket.balanceOf(testProverAddress);
    }
    // fuzz action: honest batch with mutations. mutMask: 1 = permute claims (imageId/journal/seal) between the two fills keeping ids+requestDigests in order;
    // 2 = overwrite fills[0].id with another request id; callerSel: who submits
    function fulfillMut(uint8 mutMask, uint8 idSel, uint8 callerSel) external {
        if (judged) return;
        ProofRequest memory r1 = c1.request(0); ProofRequest memory r2 = c2.request(0);
        (Fulfillment[] memory fills, AssessorReceipt memory rc) = _fills(r1, r2);
        if (mutMask & 1 != 0) {
            (fills[0].imageId, fills[1].imageId) = (fills[1].imageId, fills[0].imageId);
            (fills[0].journal, fills[1].journal) = (fills[1].journal, fills[0].journal);
            (fills[0].seal, fills[1].seal) = (fills[1].seal, fills[0].seal);
        }
        if (mutMask & 2 != 0) {
            uint8 k = idSel % 3;
            fills[0].id = k == 0 ? r2.id : (k == 1 ? c3.request(0).id : c1.request(7).id);
        }
        address caller = callerSel % 2 == 0 ? testProverAddress : c3.addr();
        int256[] memory b = _vec(); vm.recordLogs(); vm.prank(caller);
        try boundlessMarket.fulfillBatch(fills, rc) {
            judged = true; bytes32 lh = _logsHash(); bool devBal = _judge(b, "fulfillBatch");
            bool devLog = lh != honestLogs; bool devFlags = _flags(r1.id, r2.id) != honestFlags;
            if (devBal || devLog || devFlags) {
                violated = true; why = "accepted fulfillBatch with effect != honest";
                if (mutMask & 2 != 0) hitId = true; else if (mutMask & 1 != 0) hitPermute = true; else hitOther = true;
            }
        } catch { vm.getRecordedLogs(); }
    }
}
contract FuzzInvariant is Test {
    FuzzMarket m;
    function setUp() public { m = new FuzzMarket(); m.setUp(); m.init(); targetContract(address(m));
        bytes4[] memory sel = new bytes4[](1); sel[0] = FuzzMarket.fulfillMut.selector; targetSelector(FuzzSelector({addr: address(m), selectors: sel})); }
    function invariant_generic_noAcceptedDeviation() public view { assertFalse(m.violated(), m.why()); }
    function invariant_flavor_permutedClaims() public view { assertFalse(m.hitPermute(), "permuted claims accepted with different delivery (L180)"); }
    function invariant_flavor_fillIdUnbound() public view { assertFalse(m.hitId(), "fill.id not bound to requestDigest: different account charged / request marked (L193)"); }
    function invariant_flavor_other() public view { assertFalse(m.hitOther(), "other deviation"); }
}
