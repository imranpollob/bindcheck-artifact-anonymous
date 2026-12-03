// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IdentityVerificationHubImplV2} from "../src/IdentityVerificationHubImplV2.sol";
import {SelfStructs} from "../src/libraries/SelfStructs.sol";
import {IVcAndDiscloseCircuitVerifier} from "../src/interfaces/IVcAndDiscloseCircuitVerifier.sol";

// Mock disclose verifier: accepts iff keccak(pubSignals) == honest hash; proof bytes ignored.
contract MockDisclose {
    bytes32 public h; function set(bytes32 x) external { h = x; }
    function verifyProof(uint[2] calldata, uint[2][2] calldata, uint[2] calldata, uint[21] calldata p) external view returns (bool) { return keccak256(abi.encode(p)) == h; }
}
contract MockRegistry { uint public root; constructor(uint r) { root = r; } function checkIdentityCommitmentRoot(uint r) external view returns (bool) { return r == root; } }

// Consumer: records what the hub delivers (the effect). Implements onVerificationSuccess.
contract Consumer {
    bytes32 public lastEffect; uint public n;
    function onVerificationSuccess(bytes calldata output, bytes calldata userData) external { lastEffect = keccak256(abi.encode(output, userData)); n++; }
    function call(address hub, bytes calldata base, bytes calldata ctx) external { IdentityVerificationHubImplV2(hub).verify(base, ctx); }
}

contract H is Test {
    IdentityVerificationHubImplV2 hub; Consumer cons; MockDisclose md; bytes32 constant PASSPORT = bytes32(uint256(1));
    uint constant SCOPE = 4242; uint constant ROOT = 777; uint constant NULL = 9;
    bytes32 honestConfigId; bytes32 honestEffect; bool public violated; string public why;
    bool public hitUnknownConfig; bool public hitOtherConfig; bool public hitOther; bool fixedV;
    bytes32[] cfgIds;
    constructor() {
        fixedV = bytes(vm.envOr("VARIANT", string("vuln"))).length == 5;
        vm.warp(1_764_000_000);   // 2025-11-24
        hub = IdentityVerificationHubImplV2(address(new ERC1967Proxy(address(new IdentityVerificationHubImplV2()), abi.encodeCall(IdentityVerificationHubImplV2.initialize, ()))));
        md = new MockDisclose(); cons = new Consumer();
        hub.updateRegistry(PASSPORT, address(new MockRegistry(ROOT)));
        hub.updateVcAndDiscloseCircuit(PASSPORT, address(md));
        SelfStructs.VerificationConfigV2 memory c;
        c.olderThanEnabled = false; c.olderThan = 18; c.forbiddenCountriesEnabled = true; c.ofacEnabled = [false, false, false];
        honestConfigId = hub.setVerificationConfigV2(c); cfgIds.push(honestConfigId);
        // honest call
        (bytes memory base, bytes memory ctx) = _inputs(honestConfigId, "u");
        uint snap = vm.snapshotState();
        cons.call(address(hub), base, ctx); bytes32 he = cons.lastEffect();
        vm.revertToState(snap); honestEffect = he;
    }
    function _ctx(bytes32 cfg, bytes memory extra) internal view returns (bytes memory) {
        return abi.encodePacked(cfg, bytes32(block.chainid), bytes32(uint256(uint160(address(0xA11CE)))), extra);
    }
    function _uid(bytes memory ctx) internal view returns (uint) {
        bytes memory d = fixedV ? _slice(ctx, 32) : ctx;   // variant-specific: fixed hashes userContextData without configId
        return uint(uint160(ripemd160(abi.encodePacked(sha256(d)))));
    }
    function _slice(bytes memory b, uint from) internal pure returns (bytes memory r) { r = new bytes(b.length - from); for (uint i; i < r.length; i++) r[i] = b[from + i]; }
    function _pis(uint uid, uint root, uint scope) internal view returns (uint[21] memory p) {
        p[7] = NULL; p[8] = uint(PASSPORT); p[9] = root; p[19] = scope; p[20] = uid;
        p[10]=2; p[11]=5; p[12]=1; p[13]=1; p[14]=2; p[15]=4;   // 25-11-24
    }
    function _inputs(bytes32 cfg, bytes memory extra) internal returns (bytes memory base, bytes memory ctx) {
        ctx = _ctx(cfg, extra);
        uint[21] memory p = _pis(_uid(ctx), ROOT, SCOPE);
        md.set(keccak256(abi.encode(p)));
        IVcAndDiscloseCircuitVerifier.VcAndDiscloseProof memory pr;
        pr.pubSignals = p;
        base = abi.encodePacked(bytes32(uint256(2) << 248), bytes32(SCOPE), PASSPORT, abi.encode(pr));
    }
    // fuzz actions --------------------------------------------------------------
    function registerConfig(address who_, bool older, uint256 olderThan, bool forb, uint256 l0, bool o0, bool o1, bool o2) external {
        SelfStructs.VerificationConfigV2 memory c; c.olderThanEnabled = older; c.olderThan = olderThan; c.forbiddenCountriesEnabled = forb; c.forbiddenCountriesListPacked[0] = l0; c.ofacEnabled = [o0, o1, o2];
        vm.prank(who_); try hub.setVerificationConfigV2(c) returns (bytes32 id) { cfgIds.push(id); } catch {}
    }
    // The statement (public inputs) is fixed: [honest scope, root, nullifier, date, uid-of-HONEST-context]. The fuzzer varies the config id carried
    // in userContextData (honest / any registered / random), the extra user data, and who calls. mask bit0: honest cfg; bit1: registered cfg idx; else random.
    function verify(uint8 sel, uint256 idx, bytes32 rndCfg, uint8 extraSel, bytes calldata extra, address caller) external {
        bytes32 cfg = sel % 3 == 0 ? honestConfigId : (sel % 3 == 1 ? cfgIds[idx % cfgIds.length] : rndCfg);
        // Honest PIs are those computed for (honestConfigId, "u"); the fuzzed ctx is used as-is, so the user-identifier PI binds only what the contract hashes.
        bytes memory ctxHonest = _ctx(honestConfigId, "u");
        uint[21] memory p = _pis(_uid(ctxHonest), ROOT, SCOPE); md.set(keccak256(abi.encode(p)));
        IVcAndDiscloseCircuitVerifier.VcAndDiscloseProof memory pr; pr.pubSignals = p;
        bytes memory base = abi.encodePacked(bytes32(uint256(2) << 248), bytes32(SCOPE), PASSPORT, abi.encode(pr));
        bytes memory ctx = sel % 3 == 3 ? ctxHonest : abi.encodePacked(cfg, bytes32(block.chainid), bytes32(uint256(uint160(address(0xA11CE)))), extraSel % 2 == 0 ? bytes("u") : extra);
        vm.prank(caller);
        try cons.call(address(hub), base, ctx) {
            bytes32 e = cons.lastEffect();
            if (e != honestEffect) { violated = true; why = "hub delivered an effect != honest effect";
                if (cfg == honestConfigId) hitOther = true; else if (_registered(cfg)) hitOtherConfig = true; else hitUnknownConfig = true; }
        } catch {}
    }
    function _registered(bytes32 c) internal view returns (bool) { for (uint i; i < cfgIds.length; i++) if (cfgIds[i] == c) return true; return false; }
}
contract InvariantTest is Test {
    H h;
    function setUp() public { h = new H(); targetContract(address(h)); }
    function invariant_generic_noAcceptedDeviation() public view { assertFalse(h.violated(), h.why()); }
    function invariant_flavor_unknownConfigId() public view { assertFalse(h.hitUnknownConfig(), "accepted with a configId that was never registered (all-false policy)"); }
    function invariant_flavor_otherRegisteredConfig() public view { assertFalse(h.hitOtherConfig(), "accepted with a different registered (attacker-chosen) config"); }
}
