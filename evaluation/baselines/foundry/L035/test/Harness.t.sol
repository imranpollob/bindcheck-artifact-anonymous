// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;
import "forge-std/Test.sol";
import "common/Template.sol";
import { ERC20 } from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import { Shielder } from "../src/Shielder.sol";

contract Tok is ERC20 { constructor() ERC20("T","T") {} function mint(address a, uint256 v) external { _mint(a, v); } }

// ---------------- wiring (per target) ----------------
contract Handler is EffectTemplate {
    Shielder s; Tok tok; HonestOracle orc;
    address[3] actors; bool fixedVariant;
    // honest statement: depositERC20 by actors[0]
    uint256 constant H_AMOUNT = 1000; uint256 constant H_OLD = 11; uint256 constant H_NOTE = 22; uint256 constant H_SALT = 33; uint256 constant H_MAC = 44;
    uint256 H_ROOT;

    constructor() {
        fixedVariant = bytes(vm.envOr("VARIANT", string("vuln"))).length == 5;
        actors = [address(0xA11CE), address(0xB0B), address(0xCA401)];
        tok = new Tok();
        orc = new HonestOracle(); vm.etch(address(0xBEEF), address(orc).code);
        Shielder impl = new Shielder();
        s = Shielder(address(new ERC1967Proxy(address(impl), abi.encodeCall(Shielder.initialize, (address(this), 1, 2, false)))));
        s.unpause();
        for (uint i; i < 3; i++) { tok.mint(actors[i], 1e9); vm.deal(actors[i], 1e9); vm.prank(actors[i]); tok.approve(address(s), type(uint256).max); tracked.push(actors[i]); }
        tracked.push(address(s)); tokens.push(address(tok));
        // SETUP ONLY (not part of the fuzzed statement): permissive oracle to insert one note so a Merkle root exists
        HonestOracle(address(0xBEEF)).setAllowAll(true);
        vm.prank(actors[2]); s.newAccountNative(0x000100, 777, 778, 1, 2, 3, 4, 5, 6, hex"00");
        HonestOracle(address(0xBEEF)).setAllowAll(false);
        (H_ROOT,,,) = s.merkleTree();
        // register honest public-input vector (variant-specific layout) in the mock verifier oracle
        HonestOracle(address(0xBEEF)).add(_depositInputs(H_ROOT, H_OLD, H_NOTE, H_AMOUNT, address(tok), H_SALT, H_MAC, actors[0]));
        // honest call simulated in a snapshot to learn the entitled effect
        uint256 snap = vm.snapshotState();
        int256[] memory b = _vec();
        vm.prank(actors[0]);
        s.depositERC20(0x000100, address(tok), H_AMOUNT, H_OLD, H_NOTE, H_ROOT, H_SALT, H_MAC, hex"aa");
        int256[] memory hd = _sub(_vec(), b);
        vm.revertToState(snap);
        honestDelta = hd;  // written after the revert so it survives
        // after the revert the oracle etch persists (revertToState keeps it as it was set before snapshot)
    }
    function _depositInputs(uint256 root, uint256 old, uint256 note, uint256 amt, address t, uint256 salt, uint256 mac, address sender) internal view returns (bytes32) {
        uint256[] memory p = new uint256[](fixedVariant ? 8 : 7);
        p[0]=root; p[1]=old; p[2]=note; p[3]=amt;
        uint k = 4; if (fixedVariant) p[k++] = uint256(uint160(sender));
        p[k++]=uint256(uint160(t)); p[k++]=salt; p[k++]=mac;
        return keccak256(abi.encode(p)) == bytes32(0) ? bytes32(0) : bytes32(uint256(keccak256(abi.encode(p))));
    }
    function _extra() internal view override returns (uint256[] memory e) {
        e = new uint256[](3); (, uint256 nxt,,) = s.merkleTree(); e[0] = nxt; e[1] = s.nullifiers(H_OLD) != 0 ? 1 : 0; e[2] = s.nullifiers(H_OLD + 1) != 0 ? 1 : 0;
    }
    // each public-input-relevant arg: pick honest value (mask bit) or fuzzed value
    function depositERC20(uint8 senderIdx, uint8 mask, uint256 amt, uint256 old, uint256 note, uint256 salt, uint256 mac, bytes calldata proof) external {
        address snd = actors[senderIdx % 3];
        uint256 a = mask & 1 != 0 ? H_AMOUNT : amt; uint256 o = mask & 2 != 0 ? H_OLD : old; uint256 n = mask & 4 != 0 ? H_NOTE : note;
        uint256 sl = mask & 8 != 0 ? H_SALT : salt; uint256 m = mask & 16 != 0 ? H_MAC : mac;
        int256[] memory b = _vec(); vm.prank(snd);
        try s.depositERC20(0x000100, address(tok), a, o, n, H_ROOT, sl, m, proof) { _judge(b, "depositERC20"); } catch {}
    }
    function newAccountERC20(uint8 senderIdx, uint256 amt, uint256 note, uint256 pre, uint256 salt, uint256 mac, bytes calldata proof) external {
        int256[] memory b = _vec(); vm.prank(actors[senderIdx % 3]);
        try s.newAccountERC20(0x000100, address(tok), amt, note, pre, 1, 2, 3, 4, salt, mac, proof) { _judge(b, "newAccountERC20"); } catch {}
    }
    function depositNative(uint8 senderIdx, uint256 val, uint256 old, uint256 note, uint256 salt, uint256 mac, bytes calldata proof) external {
        int256[] memory b = _vec(); vm.prank(actors[senderIdx % 3]);
        try s.depositNative{value: val % 1e6}(0x000100, old, note, H_ROOT, salt, mac, proof) { _judge(b, "depositNative"); } catch {}
    }
    function withdrawERC20(uint8 senderIdx, uint256 amt, address to, uint256 old, uint256 note, address relayer, uint256 fee, uint256 salt, uint256 mac, bytes calldata proof) external {
        int256[] memory b = _vec(); vm.prank(actors[senderIdx % 3]);
        try s.withdrawERC20(0x000100, address(tok), amt, to, H_ROOT, old, note, proof, relayer, fee, salt, mac) { _judge(b, "withdrawERC20"); } catch {}
    }
}
contract InvariantTest is Test {
    Handler h;
    function setUp() public { h = new Handler(); targetContract(address(h)); }
    function invariant_noAcceptedDeviation() public view { assertFalse(h.violated(), h.why()); }
}
