// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {BoundlessRouter} from "../src/router/BoundlessRouter.sol";
import {OnChainAssessor} from "../src/router/adapters/OnChainAssessor.sol";
import {IBoundlessVerifier} from "../src/router/interfaces/IBoundlessVerifier.sol";
import {IBoundlessAssessor} from "../src/router/interfaces/IBoundlessAssessor.sol";
import {FulfillmentBatch} from "../src/types/FulfillmentBatch.sol";
import {Fulfillment} from "../src/types/Fulfillment.sol";
import {FulfillmentDataType} from "../src/types/FulfillmentData.sol";
import {SlimRequest} from "../src/types/SlimRequest.sol";
import {Predicate, PredicateType} from "../src/types/Predicate.sol";
import {Callback} from "../src/types/Callback.sol";
import {RequestId} from "../src/types/RequestId.sol";

// Mock verifier: accepts iff claimDigest == honest (the statement's public input); seal bytes ignored.
contract HonestVerifier is IBoundlessVerifier, IERC165 {
    bytes32 public honest; constructor(bytes32 h) { honest = h; }
    function verify(bytes calldata, bytes32 c) external view { require(c == honest, "no"); }
    function supportsInterface(bytes4 i) external pure returns (bool) { return i == type(IBoundlessVerifier).interfaceId || i == type(IERC165).interfaceId; }
}
// A permissionlessly registered entry (anyone may instantiate in an open class): accepts everything.
contract OpenVerifier is IBoundlessVerifier, IERC165 {
    function verify(bytes calldata, bytes32) external pure {}
    function supportsInterface(bytes4 i) external pure returns (bool) { return i == type(IBoundlessVerifier).interfaceId || i == type(IERC165).interfaceId; }
}

contract OpenAssessor is IBoundlessAssessor, IERC165 {
    function verifyAssessor(FulfillmentBatch calldata, bytes32[] calldata) external pure {}
    function supportsInterface(bytes4 i) external pure returns (bool) { return i == type(IBoundlessAssessor).interfaceId || i == type(IERC165).interfaceId; }
}
contract H is Test {
    BoundlessRouter r; OnChainAssessor oca; HonestVerifier hv; OpenVerifier ov; OpenAssessor oa; bytes4 constant A_OPEN = 0xA2000001; bool public hitAsEntry; bool public hitVerEntry;
    uint256[3] pk = [uint256(0xA1), 0xB2, 0xC3]; address[3] who;
    bytes4 constant CLS_V = 0xC0000001; bytes4 constant CLS_A = 0xA0000001;
    bytes4 constant E_HONEST = 0xE1000001; bytes4 constant E_OPEN = 0xE2000001; bytes4 constant A_ENTRY = 0xA1000001;
    bytes32 constant CLAIM = keccak256("honest claim");
    bytes32 honestTuple; bool registeredOpen;
    bool public violated; string public why; bool public hitProver; bool public hitEntry; bool public hitOther;
    constructor() {
        for (uint i; i < 3; i++) who[i] = vm.addr(pk[i]);
        BoundlessRouter impl = new BoundlessRouter();
        r = BoundlessRouter(address(new ERC1967Proxy(address(impl), abi.encodeCall(BoundlessRouter.initialize, (address(this))))));
        oca = new OnChainAssessor(); hv = new HonestVerifier(CLAIM); ov = new OpenVerifier();
        oa = new OpenAssessor();
        // most permissive assessor class the snapshot accepts (permissionless; fixed snapshot rejects this config and we fall back to curated)
        try r.addClass(CLS_A, BoundlessRouter.ClassMetadata(type(IBoundlessAssessor).interfaceId, true, false, bytes4(0), bytes32(0), "", 1_000_000, "assessor")) {}
        catch { r.addClass(CLS_A, BoundlessRouter.ClassMetadata(type(IBoundlessAssessor).interfaceId, false, false, bytes4(0), bytes32(0), "", 1_000_000, "assessor")); }
        r.addClass(CLS_V, BoundlessRouter.ClassMetadata(type(IBoundlessVerifier).interfaceId, true, true, CLS_A, bytes32(0), "", 1_000_000, "verifier"));  // permissionless class
        r.instantiate(A_ENTRY, address(oca), CLS_A, 0);
        r.instantiate(E_HONEST, address(hv), CLS_V, 0);
        honestTuple = _tuple(who[0], E_HONEST, A_ENTRY, CLAIM, CLS_V);
        // honest call must pass
        FulfillmentBatch memory b = _batch(0, E_HONEST, CLAIM, CLS_V, bytes32(uint256(1)));
        bytes32[] memory rd = new bytes32[](1); rd[0] = bytes32(uint256(1));
        r.verifyBatch(b, rd);
    }
    function _tuple(address prover, bytes4 sealSel, bytes4 asSel, bytes32 claim, bytes4 signedSel) internal pure returns (bytes32) { return keccak256(abi.encode(prover, sealSel, asSel, claim, signedSel)); }
    function _batch(uint8 pi, bytes4 sealSel, bytes32 claim, bytes4 signedSel, bytes32 reqDigest) internal view returns (FulfillmentBatch memory b) {
        b.requests = new SlimRequest[](1); b.fills = new Fulfillment[](1);
        b.requests[0] = SlimRequest({id: RequestId.wrap(1), predicate: Predicate(PredicateType.ClaimDigestMatch, abi.encodePacked(claim)), callback: Callback(address(0), 0), selector: signedSel, imageUrlHash: bytes32(0), inputDigest: bytes32(0), offerDigest: bytes32(0)});
        b.fills[0] = Fulfillment({claimDigest: claim, fulfillmentDataType: FulfillmentDataType.None, fulfillmentData: "", seal: abi.encodePacked(sealSel, hex"00")});
        b.prover = who[pi % 3];
        bytes32[] memory rds = new bytes32[](1); rds[0] = reqDigest; bytes32[] memory cds = new bytes32[](1); cds[0] = claim;
        bytes32 sh = keccak256(abi.encode(oca.FULFILLMENT_BATCH_AUTH_TYPEHASH(), b.prover, keccak256(abi.encodePacked(rds)), keccak256(abi.encodePacked(cds))));
        (uint8 v, bytes32 rr, bytes32 s) = vm.sign(pk[pi % 3], MessageHashUtils.toTypedDataHash(oca.DOMAIN_SEPARATOR(), sh));
        b.assessorSeal = abi.encodePacked(A_ENTRY, rr, s, v);
    }
    // fuzz actions ---------------------------------------------------------
    function registerOpenEntry(address who_) external { if (who_ == address(this)) return; vm.prank(who_); try r.instantiate(E_OPEN, address(ov), CLS_V, 0) { registeredOpen = true; } catch {} }
    function registerOpenAssessor(address who_) external { if (who_ == address(this)) return; vm.prank(who_); try r.instantiate(A_OPEN, address(oa), CLS_A, 0) {} catch {} }
    function verify(uint8 pi, uint8 selChoice, uint8 claimChoice, uint8 signedChoice, bytes32 claimFz, bytes32 reqDigest, uint8 asChoice) external {
        bytes4 sealSel = selChoice % 2 == 0 ? E_HONEST : E_OPEN;
        bytes32 claim = claimChoice % 2 == 0 ? CLAIM : claimFz;
        bytes4 signed_ = signedChoice % 3 == 0 ? CLS_V : (signedChoice % 3 == 1 ? E_HONEST : bytes4(0));
        FulfillmentBatch memory b = _batch(pi, sealSel, claim, signed_, reqDigest);
        bool openAs = asChoice % 2 == 1; if (openAs) b.assessorSeal = abi.encodePacked(A_OPEN, hex"00");
        bytes32[] memory rd = new bytes32[](1); rd[0] = reqDigest;
        // honest tuple models the requestor's signed selector as the class; a signed exact entry is a different (stricter) statement, so it is excluded from the honest tuple comparison on the signedSel field
        try r.verifyBatch(b, rd) {
            bool sameProver = b.prover == who[0]; bool sameEntry = sealSel == E_HONEST; bool sameClaim = claim == CLAIM;
            if (sameProver && sameEntry && sameClaim && !openAs) return;     // honest effect
            violated = true; why = "router accepted batch whose (prover, verifier entry, claim) differs from honest";
            if (openAs) hitAsEntry = true; else if (!sameProver && sameEntry && sameClaim) hitProver = true; else if (!sameEntry) hitVerEntry = true; else hitOther = true;
        } catch {}
    }
}
contract InvariantTest is Test {
    H h;
    function setUp() public { h = new H(); targetContract(address(h)); }
    function invariant_generic_noAcceptedDeviation() public view { assertFalse(h.violated(), h.why()); }
    function invariant_flavor_prover() public view { assertFalse(h.hitProver(), "accepted with prover != honest prover (only ECDSA binds it)"); }
    function invariant_flavor_verifierEntry() public view { assertFalse(h.hitVerEntry(), "accepted via a different permissionlessly registered VERIFIER entry in the signed class (by design in this protocol)"); }
    function invariant_flavor_assessorEntry() public view { assertFalse(h.hitAsEntry(), "accepted via a prover-selected permissionlessly registered ASSESSOR entry"); }
    function invariant_flavor_other() public view { assertFalse(h.hitOther(), "other deviation"); }
}
