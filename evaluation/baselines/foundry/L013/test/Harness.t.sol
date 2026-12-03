// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import "forge-std/Test.sol";
import "../target/contracts/AttestData.sol";

// ---- wiring (per target) ------------------------------------------------
uint256 constant P = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

contract DataSource {            // the external contract the consumer reads
    int256[] public d;
    function set(int256[] calldata x) external { d = x; }
    function get() external view returns (int256[] memory) { return d; }
}

// Mock verifier: accepts iff instances (mod field order) == honest vector. Proof bytes ignored.
contract MockVerifier {
    uint256[] public honest;
    constructor(uint256[] memory h) { honest = h; }
    function verifyProof(bytes calldata, uint256[] calldata inst) external view returns (bool) {
        if (inst.length != honest.length) return false;
        for (uint i; i < inst.length; i++) if (inst[i] % P != honest[i]) return false;
        return true;
    }
}

contract Handler is Test {
    DataAttestationSingle public c; DataSource public src; MockVerifier public mv;
    bytes32 public honestEffect; bool public violated; bytes32 public viol;
    uint256 public accepted;
    constructor() {
        int256[] memory x = new int256[](1); x[0] = 5e18;
        src = new DataSource(); src.set(x);
        uint[] memory sc = new uint[](1); sc[0] = 8;
        c = new DataAttestationSingle(address(src), abi.encodeWithSignature("get()"), 18, sc, 0, address(this));
        uint[] memory h = new uint[](1); h[0] = (5 * 256) % P; // honest field element
        mv = new MockVerifier(h);
        // one honest call
        bytes memory enc = abi.encodeWithSignature("verifyProof(bytes,uint256[])", bytes("p"), h);
        require(c.verifyWithDataAttestation(address(mv), enc), "honest");
        honestEffect = _effect();
    }
    // effect snapshot = what the consumer's attested data source says (+ consumer config)
    function _effect() internal view returns (bytes32) { return keccak256(abi.encode(src.get(), c.admin(), c.instanceOffset())); }
    function _check(bool ok) internal { if (ok) { accepted++; if (_effect() != honestEffect) { violated = true; viol = _effect(); } } }

    // fuzzed actions -------------------------------------------------------
    function setData(int256 a) external { int256[] memory x = new int256[](1); x[0] = a; src.set(x); }
    function setDataN(int256 a, int256 b) external { int256[] memory x = new int256[](2); x[0]=a; x[1]=b; src.set(x); }
    function verifyStd(bytes calldata proof, uint256[] calldata inst, address sender) external {
        bytes memory enc = abi.encodeWithSignature("verifyProof(bytes,uint256[])", proof, inst);
        vm.prank(sender);
        try c.verifyWithDataAttestation(address(mv), enc) returns (bool ok) { _check(ok); } catch {}
    }
    function verifyRaw(bytes calldata enc, address sender) external {
        vm.prank(sender);
        try c.verifyWithDataAttestation(address(mv), enc) returns (bool ok) { _check(ok); } catch {}
    }
    function verifyOffset(bytes calldata proof, uint256[] calldata inst, uint256 off) external { // non-canonical ABI
        bytes memory std = abi.encodeWithSignature("verifyProof(bytes,uint256[])", proof, inst);
        bytes memory enc = abi.encodePacked(bytes4(std), off, abi.encode(proof, inst));
        try c.verifyWithDataAttestation(address(mv), enc) returns (bool ok) { _check(ok); } catch {}
    }
    function updateCalls(address t, bytes calldata cd, uint256 dec, address sender) external {
        vm.prank(sender); try c.updateAccountCalls(t, cd, dec) {} catch {}
    }
}

contract InvariantTest is Test {
    Handler h;
    function setUp() public { h = new Handler(); targetContract(address(h)); }
    // GENERIC invariant: no accepted call may leave an effect that differs from the honest entitlement
    function invariant_noAcceptedDeviation() public view { assertFalse(h.violated(), "accepted call with effect != honest"); }
}
