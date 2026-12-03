#!/usr/bin/env python3
"""Genericity check (paper Section 6.1, "Development protocol"): fails if a prompt or a source file of the tool
contains a project name, file name, function name, address or other identifier taken from the ground truth of the
benchmarks, so that every rule stays a general statement about binding.

    python3 -m bindcheck genericity [--ground-truth FILE.csv ...]

Tokens come from the ground-truth files of the benchmarks (columns `family`, `repo`, `consumer_file`,
`consumer_function`, `unbound_value`, `effect`): family names and their words, repository names, file names,
camelCase / snake_case identifiers and hex addresses. Checked files: the prompts and every source file of the tool.
Generic words and SDK/spec identifiers are on ALLOW.
"""
import csv, os, re, sys

TOOL = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TOOL)
DEFAULT_GT = [os.path.join(ROOT, "evaluation", "benchmarks", n) for n in ("benchmark.csv", "development.csv")]
ALLOW = {
    # generic words and idioms (plain English or ZK/SDK vocabulary)
    "verifyProof", "msg.sender", "publicValues", "public_values", "nullifierHash", "prevStateRoot", "stateRoot",
    "chain_id", "chainId", "chainid", "block_hash", "blockHash", "block_number", "blockNumber", "program_id",
    "image_id", "imageId", "vkey", "verify", "commit", "journal", "main", "proof", "verifier", "_verify", "abi.decode",
    "public_inputs", "publicInputs", "pubSignals", "_pubSignals", "verifyingKey", "ImageID", "ChainSpec",
    "claimDigest", "checkField", "next_sync_committee", "sync_committee", "genesis_root", "genesisRoot",
    "transferFrom", "safeTransfer", "nullifier", "commitment", "merkleRoot", "merkle_root", "isDKIMPublicKeyHashValid",
    "DKIMRegistry", "IDKIMRegistry", "UserOverrideableDKIMRegistry", "EmailVerifier", "bodyHashIndex",
    "precomputedSHA", "HonkVerifier", "UltraVerifier", "IRiscZeroVerifier", "RiscZeroVerifierRouter",
    "ISP1Verifier", "SP1VerifierGateway", "SP1MockVerifier", "_msgSender", "tx.origin", "block.chainid",
    "address(this)", "programVKey", "lib.rs", "main.rs", "main.nr", "lib.nr", "Verifier.sol", "guest", "Nargo.toml",
    "Cargo.toml", "Prover.toml", "package.json", "foundry.toml", "remappings.txt", "verifier.sol", "Groth16Verifier",
    "PlonkVerifier", "verifyTx", "verifyBatch", "commitBatch", "proveBatch", "finalizeBatch", "withdrawRoot",
    "postStateRoot", "parentStateRoot", "stateRoots", "prev_state_root", "post_state_root", "batch_hash",
    "parent_beacon_block_root", "l1_block_hash", "executionStateRoot", "execution_state_root", "header_hash",
    "headerHash", "trustedHeader", "trusted_header", "prevHeader", "prev_header", "light_client", "LightClient",
    "validatorSet", "validator_set", "syncCommittee", "SyncCommittee", "nextSyncCommittee", "mrEnclave", "reportData",
    "report_data", "proofType", "ProofType", "verifierFor", "requiredProofs", "permit", "sp1_zkvm", "risc0_zkvm",
    "config.rs", "client.rs", "io.rs", "email.rs", "update", "register", "claim", "withdraw", "deposit", "execute",
    "Commitment", "Define", "n/a", "try_from", "verifyEpoch", "validateHeader", "Pairing", "IVerifier", "timed_out", "prove", "protocol",
}
WORD_ALLOW = {"risc", "zero", "boundless", "succinct", "anon", "contract", "call", "core", "labs", "apps", "oracle",
              "relay", "rollup", "contracts", "drops", "light", "client", "verifier", "data", "self", "email",
              "protocol", "ownership", "structure", "term", "bridge"}  # family words that are also generic terms




def tokens(gt_files):
    T = {}
    def add(t, why):
        t = t.strip().strip("`'\".,;:()[]{}")
        if len(t) >= 5 and t not in ALLOW:
            T.setdefault(t, why)
    ident = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:[A-Z][a-z0-9]+|_[A-Za-z0-9]+)[A-Za-z0-9_]*\b")
    files = re.compile(r"\b[\w.-]+\.(?:sol|rs|circom|nr|go|ts|js|toml)\b")
    addr = re.compile(r"0x[0-9a-fA-F]{40}")
    fams = set()
    for p in gt_files:
        if not os.path.exists(p):
            continue
        for r in csv.DictReader(open(p, encoding="utf-8")):
            if r.get("family"):
                fams.add(r["family"])
            for part in re.split(r"[/@]", r.get("repo") or ""):
                add(part, "repo")
            for k in ("consumer_file", "consumer_function"):
                for part in re.split(r"[|,/]", r.get(k) or ""):
                    add(part.strip(), k)
            for k in ("unbound_value", "effect"):
                v = r.get(k) or ""
                for m in ident.finditer(v):
                    add(m.group(0), k)
                for m in files.finditer(v):
                    add(m.group(0), k + ":file")
                for m in addr.finditer(v):
                    add(m.group(0), "address")
    words = set()
    for f in fams:
        add(f, "family")
        for w in re.split(r"[\s()/,-]+", f):
            if len(w) >= 4 and w.lower() not in WORD_ALLOW:
                words.add(w)
    return T, words


def files_to_check():
    out = []
    for d, ds, fs in os.walk(TOOL):
        ds[:] = sorted(x for x in ds if x != "__pycache__")
        for f in sorted(fs):
            if (f.endswith(".md") or f.endswith(".py")) and f != "genericity_check.py":
                out.append(os.path.join(d, f))
    return out


def hits(text, T, words):
    h = set()
    for t in T:
        if re.search(r"(?<![A-Za-z0-9_])" + re.escape(t) + r"(?![A-Za-z0-9_])", text):
            h.add(t)
    for w in words:
        if re.search(r"\b" + re.escape(w) + r"\b", text, re.I):
            h.add("word:" + w)
    return h


def add_arguments(p):
    p.add_argument("--ground-truth", nargs="*", default=DEFAULT_GT, help="benchmark ground-truth CSV files")


def run(a):
    T, words = tokens(a.ground_truth)
    bad = 0
    for f in files_to_check():
        cur = hits(open(f, encoding="utf-8", errors="replace").read(), T, words)
        if cur:
            bad += len(cur)
            print(f"HIT  {os.path.relpath(f, ROOT)}: " + ", ".join(f"{t} ({T.get(t, 'family word')})" for t in sorted(cur)))
    print(f"{len(T)} tokens, {len(words)} family words; hits: {bad}")
    return 1 if bad else 0
