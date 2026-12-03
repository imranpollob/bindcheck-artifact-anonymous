// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;
import "forge-std/Test.sol";
import "common/Template.sol";
import {Groth16EpochVerifier} from "src/verifier/Groth16EpochVerifier.sol";

contract Exposed is Groth16EpochVerifier {
    constructor(address o) Groth16EpochVerifier(o) {}
    function info(uint32 a, uint32 b, uint32 c) external view returns (uint256 icx, address k, uint256 icLen) {
        VKPointers storage v = epochVkRegistry[a][b][c]; return (v.icxSources.length, v.vkConstants, v.icLen);
    }
}
// Honest statement: the owner registers VK (2,2,2) -> constants K, icLen 5. Fuzzer varies caller, key triple, args (honest-or-fuzzed mask), order.
// Trusted-owner calls with mutated args are a different governance statement, not fuzzed (owner always uses honest args).
contract H37 is EffectTemplate {
    Exposed v; address owner = address(0x0E); address K = address(0xC0DE);
    function _extra() internal view override returns (uint256[] memory e) {
        e = new uint256[](6);
        (uint256 a, address k, uint256 l) = v.info(2, 2, 2); e[0] = a; e[1] = uint256(uint160(k)); e[2] = l;
        (a, k, l) = v.info(3, 3, 3); e[3] = a; e[4] = uint256(uint160(k)); e[5] = l;
    }
    constructor() {
        v = new Exposed(owner);
        uint256 s = vm.snapshotState(); int256[] memory b0 = _vec();
        address[] memory x = new address[](1); x[0] = address(1);
        vm.prank(owner); v.registerEpochVK(2, 2, 2, x, x, K, 5);
        int256[] memory d = _sub(_vec(), b0); vm.revertToState(s); honestDelta = d;
    }
    function fz(uint8 who, uint8 mask, uint32 a, uint32 b, uint32 c, address[] calldata icx, address kc, uint256 icLen) external {
        address caller = who % 2 == 0 ? owner : address(uint160(0xBAD0 + who));
        bool isOwner = caller == owner;
        address[] memory x = new address[](1); x[0] = address(1);
        uint32 A = (!isOwner && mask & 1 != 0) ? a : 2; uint32 B = (!isOwner && mask & 2 != 0) ? b : 2; uint32 C = (!isOwner && mask & 4 != 0) ? c : 2;
        address[] memory ix = (!isOwner && mask & 8 != 0) ? icx : x; address k = (!isOwner && mask & 16 != 0) ? kc : K; uint256 l = (!isOwner && mask & 32 != 0) ? icLen : 5;
        int256[] memory before = _vec();
        vm.prank(caller);
        try v.registerEpochVK(A, B, C, ix, ix, k, l) { _judge(before, "registerEpochVK accepted with effect != honest"); } catch {}
    }
}
contract L037Test is Test {
    H37 h;
    function setUp() external { h = new H37(); targetContract(address(h)); }
    function invariant_effect() external view { assertFalse(h.violated(), h.why()); }
}
contract L037Control is Test {
    function test_honest() external { H37 h = new H37(); h.fz(0, 0, 0, 0, 0, new address[](0), address(0), 0); assertEq(h.acceptedCalls(), 1); assertFalse(h.violated()); }
    function test_nonOwnerRejected() external { H37 h = new H37(); h.fz(1, 0x3f, 3, 3, 3, new address[](1), address(5), 5); assertEq(h.acceptedCalls(), 0); }
}
