#!/bin/sh
# Exact invocations of the static analyzers and circuit analyzers used for the baselines.
#   run_static.sh slither|mythril|circomspect|picus|nargo  FILE_OR_DIR  OUTDIR  [SOLC_VERSION]
# FILE is the consumer file of the target (Solidity or Circom); for nargo, the Noir package directory.
# Run it twice per target: once inside the benchmark snapshot, and once inside a build-enabled copy (the repository at
# the same commit with its git submodules at their pinned revisions, JavaScript dependencies installed from the
# lockfile, and circomlib on the include path). Report the better of the two (paper, Section 6.1).
set -u
TOOL="$1"; TARGET="$2"; OUT="$3"; SOLV="${4:-0.8.26}"
mkdir -p "$OUT"
case "$TOOL" in
  slither)      # Slither 0.11.x, default detectors, JSON output; remappings from `forge remappings` when the project has foundry.toml
    slither "$TARGET" --compile-force-framework solc --solc-solcs-select "$SOLV" ${REMAPS:+--solc-remaps "$REMAPS"} \
            --filter-paths "lib|test|node_modules" --json "$OUT/slither.json" --disable-color ;;
  mythril)      # Mythril 0.24.x; one run per consumer contract, 600 s execution timeout, JSON output
    myth analyze "$TARGET" --solv "$SOLV" ${SOLC_JSON:+--solc-json "$SOLC_JSON"} --execution-timeout 600 \
         --solver-timeout 10000 -t 2 --max-depth 22 --no-onchain-data -o json >"$OUT/mythril.json" ;;
  circomspect)  # circomspect, default level INFO, SARIF output; -L adds an include directory for circomlib
    circomspect "$TARGET" -l INFO -s "$OUT/circomspect.sarif" ${CIRCOMLIB:+-L "$CIRCOMLIB"} ;;
  picus)        # Picus (Racket, cvc5 as solver), under a 600 s limit per circuit
    timeout 600 ./run-picus "$TARGET" >"$OUT/picus.log" 2>&1 ;;
  nargo)        # Noir type and constraint-syntax check
    (cd "$TARGET" && nargo check) >"$OUT/nargo.log" 2>&1 ;;
  *) echo "unknown tool $TOOL" >&2; exit 2 ;;
esac
