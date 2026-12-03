#!/bin/sh
# End-to-end run of the CLI on a toy project with a stub instead of the model (no model call, no network).
#   sh tests/smoke_test.sh
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$(mktemp -d)"
STUB="$OUT/model"
printf '#!/bin/sh\nexec python3 %s "$@"\n' "$HERE/stub_model.py" > "$STUB"
chmod +x "$STUB"
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1

echo "== scan"
python3 -m bindcheck scan "$HERE/toy" --out "$OUT/run.json" --log "$OUT/run.jsonl" --model-cmd "$STUB" --total-min 20 --session-min 18 2>"$OUT/run.err" || { cat "$OUT/run.err"; exit 1; }
tail -n 2 "$OUT/run.err"
echo "== reconcile"
python3 -m bindcheck reconcile "$HERE/toy" --scan "$OUT/run" --out "$OUT/reconciled.json" --cache "$OUT/cache" --model-cmd "$STUB" 2>"$OUT/rec.err" || { cat "$OUT/rec.err"; exit 1; }
tail -n 1 "$OUT/rec.err"
echo "== coverage"
python3 -m bindcheck coverage "$HERE/toy" "$OUT/run.jsonl" --out "$OUT/coverage.json"
echo "== genericity"
python3 -m bindcheck genericity
python3 - "$OUT" <<'PY'
import json, sys
o = sys.argv[1]
ws = json.load(open(o + "/reconciled.json"))
cov = json.load(open(o + "/coverage.json"))
assert len(ws) == 1 and ws[0]["unbound_value"] == "recipient", ws
assert cov["complete"] and cov["entries_required"] == 1 and cov["statements_required"] == 1, cov
print("smoke test passed:", len(ws), "warning,", "coverage complete")
PY
