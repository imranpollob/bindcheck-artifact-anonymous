// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;
import "forge-std/Test.sol";
import "common/Template.sol";
import {TransparentUpgradeableProxy} from "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";
import {AuthRegistry} from "src/AuthRegistry.sol";
import {EcdsaSig} from "src/interfaces/IStructs.sol";

// Honest statement: account owner O registers auth key K (valid EIP-712 signature by O). Fuzzer varies caller, every arg
// (honest-or-fuzzed per arg mask), signature (honest sig for honest args / random), call order (register/rotate).
contract H16 is EffectTemplate {
    AuthRegistry reg; uint256 constant OPK = 0xA11CE; address ownerA; address relay = address(0x5E1A);
    uint256 constant PKX = 15836372343211832006828833031571087401945044377577570170285606102491215895900;
    uint256 constant PKY = 7801528930831391612913542953849263092120765287178679640990215688947513841260;
    uint256 constant PK2X = 6051870528627443215417572713686187686603320022838464173412598084084592599717;
    uint256 constant SALT = 123;
    bytes32 constant D_T = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 constant REG_T = keccak256("Register(uint256 accountId,uint256 authPkX,uint256 authPkY,uint64 expiry,uint256 nonce)");
    bytes32 constant ROT_T = keccak256("Rotate(uint256 accountId,uint256 oldAuthPkX,uint256 authPkX,uint256 authPkY,uint64 expiry,uint256 nonce)");
    function _extra() internal view override returns (uint256[] memory e) {
        e = new uint256[](3); e[0] = reg.registryRoot(); e[1] = uint256(uint160(reg.ownerOf(reg.computeAccountId(ownerA, SALT)))); e[2] = reg.nonces(reg.computeAccountId(ownerA, SALT));
    }
    function _dom() internal view returns (bytes32) { return keccak256(abi.encode(D_T, keccak256("PB:AuthRegistry:vNext"), keccak256("1"), block.chainid, address(reg))); }
    function _sign(bytes32 sh) internal view returns (EcdsaSig memory s) {
        (uint8 v, bytes32 r, bytes32 ss) = vm.sign(OPK, keccak256(abi.encodePacked("\x19\x01", _dom(), sh))); s = EcdsaSig(v, r, ss);
    }
    function _regSig(uint256 id, uint256 x, uint256 y, uint64 ex) internal view returns (EcdsaSig memory) {
        return _sign(keccak256(abi.encode(REG_T, id, x, y, ex, reg.nonces(id))));
    }
    constructor() {
        ownerA = vm.addr(OPK);
        AuthRegistry impl = new AuthRegistry(20);
        reg = AuthRegistry(address(new TransparentUpgradeableProxy(address(impl), address(0xAD), abi.encodeCall(AuthRegistry.initialize, (address(this))))));
        tracked.push(ownerA);
        uint256 s = vm.snapshotState(); int256[] memory b0 = _vec();
        uint256 id = reg.computeAccountId(ownerA, SALT);
        EcdsaSig memory hs = _regSig(id, PKX, PKY, 0); vm.prank(ownerA); reg.register(SALT, PKX, PKY, 0, ownerA, hs);
        int256[] memory d = _sub(_vec(), b0); vm.revertToState(s); honestDelta = d;
    }
    // fz: one fuzzed register call (honest sig only when args equal honest args; otherwise honest-key sig over the mutated args when signMut)
    function fzRegister(uint8 who, uint8 mask, uint256 salt, uint256 x, uint256 y, uint64 ex, address expOwner, bool signMut, uint256 r, uint256 sv, uint8 v) external {
        address c = who % 3 == 0 ? ownerA : (who % 3 == 1 ? relay : address(0xBAD));
        uint256 sa = mask & 1 != 0 ? salt : SALT; uint256 xx = mask & 2 != 0 ? x : PKX; uint256 yy = mask & 4 != 0 ? y : PKY;
        uint64 e = mask & 8 != 0 ? ex : 0; address eo = mask & 16 != 0 ? expOwner : ownerA;
        // signMut => the HONEST signature (over honest args) is replayed with possibly mutated args; the owner key never signs any other statement
        EcdsaSig memory sig = signMut ? _regSig(reg.computeAccountId(ownerA, SALT), PKX, PKY, 0) : EcdsaSig(v, bytes32(r), bytes32(sv));
        int256[] memory before = _vec();
        vm.prank(c);
        try reg.register(sa, xx, yy, e, eo, sig) {
            // only judge effects on the honest account (the tracked statement); other accounts' registration is outside the honest entitlement only if signed by their owner
            _judge(before, "register accepted with effect != honest");
        } catch {}
    }
    function fzRotate(uint8 who, uint256 newX, bool signMut, uint64 ex) external {
        address c = who % 3 == 0 ? ownerA : address(0xBAD);
        uint256 id = reg.computeAccountId(ownerA, SALT); uint256 nx = newX % 2 == 0 ? PK2X : newX;
        signMut; EcdsaSig memory sig = EcdsaSig(27, bytes32(newX), bytes32(newX)); // an owner-signed rotation is a different, legitimate statement; attacker cannot forge
        int256[] memory before = _vec();
        vm.prank(c);
        try reg.rotate(id, PKX, nx, PKY, ex, sig) { _judge(before, "rotate accepted with effect != honest"); } catch {}
    }
}
contract L016Test is Test {
    H16 h;
    function setUp() external { h = new H16(); targetContract(address(h)); }
    function invariant_effect() external view { assertFalse(h.violated(), h.why()); }
}
contract L016Control is Test {
    function test_honestReachable() external { H16 h = new H16(); h.fzRegister(0, 0, 0, 0, 0, 0, address(0), true, 0, 0, 0); assertEq(h.acceptedCalls(), 1); assertFalse(h.violated()); }
}
