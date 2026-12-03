// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "forge-std/Test.sol";
import "common/Template.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ZkEvmV2} from "../target/ZkEvmV2.sol";
import {IZkEvmV2} from "../target/IZkEvmV2.sol";

// Mock verifier: learn mode records the honest public input; enforce mode accepts iff input[0] == honest. Proof bytes ignored.
contract MockPlonk {
    uint256 public honest; bool public enforce;
    function lock() external { enforce = true; }
    function Verify(bytes memory, uint256[] memory in_) external returns (bool) {
        if (!enforce) { honest = in_[0]; return true; }
        return in_[0] == honest;
    }
}

contract H5 is EffectTemplate {
    ZkEvmV2 z; MockPlonk mp; address op = address(0x0F); address admin = address(0xAD);
    bytes32 constant R = keccak256("honest root"); uint32 constant T = 1000; bytes32 constant P = keccak256("genesis");
    function _extra() internal view override returns (uint256[] memory e) {
        e = new uint256[](3); e[0] = z.currentL2BlockNumber(); e[1] = z.currentTimestamp(); e[2] = uint256(z.stateRootHashes(1));
    }
    function _blocks(bytes32 root, uint32 ts, bytes memory tx0) internal pure returns (IZkEvmV2.BlockData[] memory b) {
        b = new IZkEvmV2.BlockData[](1);
        b[0].blockRootHash = root; b[0].l2BlockTimestamp = ts;
        b[0].transactions = new bytes[](1); b[0].transactions[0] = tx0;
        b[0].l2l1logs = new bytes[](0); b[0].batchReceptionIndices = new uint16[](0);
    }
    constructor() {
        vm.warp(10_000);
        mp = new MockPlonk();
        ZkEvmV2 impl = new ZkEvmV2();
        address[] memory ops = new address[](1); ops[0] = op;
        z = ZkEvmV2(payable(address(new ERC1967Proxy(address(impl), abi.encodeCall(ZkEvmV2.initialize, (P, 0, address(mp), admin, ops, 1 days, 1000 ether))))));
        // learn honest public-input hash in a snapshot, record honest effect, revert, then pin the verifier to the honest hash
        uint256 s = vm.snapshotState();
        int256[] memory b0 = _vec();
        vm.prank(op); z.finalizeBlocks(_blocks(R, T, hex"01"), "", 0, P);
        uint256 h = mp.honest();
        int256[] memory d = _sub(_vec(), b0);
        vm.revertToState(s);
        honestDelta = d; // assigned after the revert
        vm.store(address(mp), bytes32(uint256(0)), bytes32(h)); mp.lock();
    }
    function fz(uint8 who, uint8 mask, bytes32 root, uint32 ts, bytes calldata tx0, bytes32 parent, uint256 ptype) external {
        address c = who % 3 == 0 ? op : (who % 3 == 1 ? admin : address(0xBAD));
        bytes32 r = mask & 1 != 0 ? root : R; uint32 t = mask & 2 != 0 ? ts : T;
        bytes memory x = mask & 4 != 0 ? tx0 : bytes(hex"01"); bytes32 p = mask & 8 != 0 ? parent : z.stateRootHashes(z.currentL2BlockNumber());
        uint256 pt = mask & 16 != 0 ? ptype : 0;
        int256[] memory before = _vec();
        vm.prank(c);
        try z.finalizeBlocks(_blocks(r, t, x), "", pt, p) { _judge(before, "finalizeBlocks accepted with effect != honest"); } catch {}
    }
    function invariant_effect() external view { assertFalse(violated, why); }
}
contract L005Test is Test {
    H5 h;
    function setUp() external { h = new H5(); targetContract(address(h)); bytes4[] memory s = new bytes4[](1); s[0] = H5.fz.selector; targetSelector(FuzzSelector(address(h), s)); }
    function invariant_effect() external view { assertFalse(h.violated(), h.why()); }
}
contract L005Control is Test {
    function test_honestPathReachable() external { H5 h = new H5(); h.fz(0, 0, 0, 0, "", 0, 0); assertEq(h.acceptedCalls(), 1); assertFalse(h.violated()); }
    function test_mutantRejected() external { H5 h = new H5(); h.fz(0, 1, bytes32(uint256(7)), 0, "", 0, 0); assertEq(h.acceptedCalls(), 0); }
}
