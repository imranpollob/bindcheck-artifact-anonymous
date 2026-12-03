// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;
import "forge-std/Test.sol";
import "common/Template.sol";
import {AnonAadhaar} from "../src/AnonAadhaar.sol";
import {AnonAadhaarVote} from "../src/example/AnonAadhaarVote.sol";
import {IAnonAadhaarGroth16Verifier} from "../interfaces/IAnonAadhaarGroth16Verifier.sol";

// Mock verifier: accepts iff keccak(publicInputs) == honest hash; proof ignored.
contract MockV is IAnonAadhaarGroth16Verifier {
    bytes32 public h; function set(bytes32 x) external { h = x; }
    function verifyProof(uint[2] calldata, uint[2][2] calldata, uint[2] calldata, uint[9] calldata p) external view returns (bool) { return keccak256(abi.encode(p)) == h; }
}

contract H is EffectTemplate {
    AnonAadhaar aa; AnonAadhaarVote vote; MockV mv;
    address[3] act = [address(0xA11CE), address(0xB0B), address(0xCA401)];
    uint constant SEED = 1234; uint constant NUL = 777; uint constant PUB = 99;
    uint ts; uint[4] RA = [uint(1), 0, 560001, 29];   // honest revealArray [age, gender, pincode-slot, state-slot]
    bool public hitProposalOnly; bool public hitOther; bytes32 honestArgs; bool public vViol; bool public ranVerify;
    constructor() {
        vm.warp(1_700_000_000); ts = block.timestamp;
        mv = new MockV(); aa = new AnonAadhaar(address(mv), PUB);
        string[] memory ps = new string[](2); ps[0] = "a"; ps[1] = "b";
        vote = new AnonAadhaarVote("q", ps, address(aa));
        uint sig = uint(uint160(act[0]));
        uint sh = uint(keccak256(abi.encodePacked(sig))) >> (bytes(vm.envOr("VARIANT", string("vuln"))).length == 5 ? 3 : 8);   // variant-specific signal-hash shift
        uint[9] memory pi = [PUB, NUL, ts, RA[0], RA[1], RA[2], RA[3], SEED, sh];
        mv.set(keccak256(abi.encode(pi)));
        honestArgs = keccak256(abi.encode(SEED, NUL, ts, sig, RA));
        for (uint i; i < 3; i++) tracked.push(act[i]);
        uint snap = vm.snapshotState(); int256[] memory b = _vec();
        vm.prank(act[0]); vote.voteForProposal(0, SEED, NUL, ts, sig, RA, [uint(1),2,3,4,5,6,7,8]);
        int256[] memory hd = _sub(_vec(), b); vm.revertToState(snap); honestDelta = hd;
    }
    function _extra() internal view override returns (uint256[] memory e) {
        e = new uint256[](4); e[0] = vote.getTotalVotes(); e[1] = vote.hasVoted(NUL) ? 1 : 0; e[2] = vote.hasVoted(NUL+1) ? 1 : 0;
        (, uint c0) = vote.getProposal(0); e[3] = c0;
    }
    function _pick(uint8 mask, uint8 bit, uint honest, uint fz) internal pure returns (uint) { return mask & (1 << bit) != 0 ? honest : fz; }
    function voteFor(uint8 snd, uint8 mask, uint8 prop, uint seed, uint nul, uint t, uint sig, uint r0, uint r1, uint r2, uint r3, uint[8] calldata pr) external {
        uint[4] memory ra = [_pick(mask,4,RA[0],r0), _pick(mask,5,RA[1],r1), _pick(mask,6,RA[2],r2), _pick(mask,7,RA[3],r3)];
        address s = act[snd % 3];
        uint sg = mask & 8 != 0 ? uint(uint160(s)) : sig;   // 'signal' honest-for-this-sender or fuzzed
        if (mask & 1 != 0) sg = uint(uint160(act[0]));
        int256[] memory b = _vec(); vm.prank(s);
        try vote.voteForProposal(prop % 3, _pick(mask,0,SEED,seed), _pick(mask,1,NUL,nul), _pick(mask,2,ts,t), sg, ra, pr) {
            bool dev = _judge(b, "voteForProposal");
            if (dev) { if (keccak256(abi.encode(SEED, NUL, ts, sg, ra, s)) == keccak256(abi.encode(SEED, NUL, ts, uint(uint160(act[0])), RA, act[0])) && prop % 3 != 0) hitProposalOnly = true; else hitOther = true; }
        } catch {}
    }
    // direct view call on AnonAadhaar: any accepted call must carry exactly the honest arguments
    function verifyDirect(uint8 mask, uint seed, uint nul, uint t, uint sig, uint r0, uint r1, uint r2, uint r3, uint[8] calldata pr) external {
        uint[4] memory ra = [_pick(mask,4,RA[0],r0), _pick(mask,5,RA[1],r1), _pick(mask,6,RA[2],r2), _pick(mask,7,RA[3],r3)];
        uint a = _pick(mask,0,SEED,seed); uint n = _pick(mask,1,NUL,nul); uint tt = _pick(mask,2,ts,t); uint sg = _pick(mask,3,uint(uint160(act[0])),sig);
        try aa.verifyAnonAadhaarProof(a, n, tt, sg, ra, pr) returns (bool ok) {
            if (ok && keccak256(abi.encode(a, n, tt, sg, ra)) != honestArgs) { vViol = true; violated = true; why = "verify accepted non-honest args"; }
            if (ok) ranVerify = true;
        } catch {}
    }
}
contract InvariantTest is Test {
    H h;
    function setUp() public { h = new H(); targetContract(address(h)); }
    function invariant_generic_noAcceptedDeviation() public view { assertFalse(h.violated(), h.why()); }
    // flavours: proposalIndex is an app choice outside the statement (other warning); anything else would be GT-relevant
    function invariant_flavor_proposalOnly() public view { assertFalse(h.hitProposalOnly(), "vote for a different proposal under the honest proof"); }
    function invariant_flavor_verifyDirect() public view { assertFalse(h.vViol(), "AnonAadhaar.verify accepted non-honest args"); }
    function invariant_flavor_otherDeviation() public view { assertFalse(h.hitOther(), "accepted call with non-proposal deviation"); }
}
