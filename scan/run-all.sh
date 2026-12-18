#!/usr/bin/env bash
# Local / fleet use: every scanner, then the gate, against one checkout.
#   scan/run-all.sh <target> <out> [gate args...]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TARGET=${1:?target dir}; OUT=${2:?out dir}; shift 2
for step in sast sca secrets; do "$HERE/scan.sh" "$step" "$TARGET" "$OUT"; done
python3 "$HERE/gate.py" "$OUT"/raw/*.sarif --out-dir "$OUT" "$@"
