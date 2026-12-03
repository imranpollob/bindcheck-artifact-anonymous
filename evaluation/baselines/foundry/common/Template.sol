// SPDX-License-Identifier: MIT
pragma solidity >=0.8.17;
import "forge-std/Test.sol";

interface IBal { function balanceOf(address) external view returns (uint256); }

/// Public-input oracle used by mock verifiers: accepts only registered honest vectors.
contract HonestOracle {
    mapping(bytes32 => bool) public ok; bool public allowAll;
    function setAllowAll(bool b) external { allowAll = b; }
    function add(bytes32 h) external { ok[h] = true; }
    fallback(bytes calldata d) external returns (bytes memory) { return abi.encode(allowAll || ok[abi.decode(d, (bytes32))]); }
}

/// GENERIC effect-equivalence template (identical for every target; only wiring differs).
/// effect vector = [ETH balance of each tracked account..., token balance of each tracked account per token..., extra state words...]
/// The honest effect is the delta produced by simulating the honest call in a snapshot that is then reverted.
/// Invariant: every accepted call's effect delta == honest effect delta, or is a no-op.
abstract contract EffectTemplate is Test {
    address[] internal tracked;    // accounts whose balances are part of the effect
    address[] internal tokens;     // ERC20s tracked
    int256[] internal honestDelta;
    bool public violated; string public why;
    uint256 public acceptedCalls;

    function _extra() internal view virtual returns (uint256[] memory) { return new uint256[](0); }

    function _vec() internal view returns (int256[] memory v) {
        uint256[] memory ex = _extra();
        v = new int256[](tracked.length * (1 + tokens.length) + ex.length);
        uint k;
        for (uint i; i < tracked.length; i++) v[k++] = int256(tracked[i].balance);
        for (uint t; t < tokens.length; t++) for (uint i; i < tracked.length; i++) v[k++] = int256(IBal(tokens[t]).balanceOf(tracked[i]));
        for (uint e; e < ex.length; e++) v[k++] = int256(ex[e]);
    }
    function _sub(int256[] memory a, int256[] memory b) internal pure returns (int256[] memory d) {
        d = new int256[](a.length); for (uint i; i < a.length; i++) d[i] = a[i] - b[i];
    }
    function _eq(int256[] memory a, int256[] memory b) internal pure returns (bool) {
        return keccak256(abi.encode(a)) == keccak256(abi.encode(b));
    }
    function _isZero(int256[] memory a) internal pure returns (bool) {
        for (uint i; i < a.length; i++) if (a[i] != 0) return false; return true;
    }
    // call before the honest call / after it (wiring does the revert via vm.revertTo)
    function _recordHonest(int256[] memory before) internal { honestDelta = _sub(_vec(), before); }

    /// wiring calls this around every fuzzed call that did NOT revert
    function _judge(int256[] memory before, string memory what) internal returns (bool dev) {
        int256[] memory d = _sub(_vec(), before);
        if (_isZero(d)) return false;
        acceptedCalls++;
        if (!_eq(d, honestDelta)) { violated = true; why = what; return true; }
        return false;
    }
}
