#!/usr/bin/env bash
# Install a cleaned skill after a clean verdict, and write REPORT.md.
# Usage: bash scripts/install.sh <working-copy> <skills-destination> [--workdir .guard-work]
set -euo pipefail

SRC="${1:?usage: install.sh <working-copy> <skills-destination> [--workdir DIR]}"
DEST="${2:?usage: install.sh <working-copy> <skills-destination> [--workdir DIR]}"
WORKDIR="${4:-.guard-work}"

VERDICT=$(python3 -c "import json;print(json.load(open('$WORKDIR/verdict.json'))['verdict'])" 2>/dev/null || echo MISSING)
if [ "$VERDICT" != "INSTALL" ]; then
  echo "refusing to install: last verdict is $VERDICT, not INSTALL" >&2
  exit 1
fi

NAME=$(basename "$SRC")
TARGET="$DEST/$NAME"
if [ -e "$TARGET" ]; then
  echo "refusing to overwrite existing $TARGET" >&2
  exit 1
fi
mkdir -p "$DEST"
cp -r "$SRC" "$TARGET"

python3 - "$WORKDIR" "$TARGET" <<'PY'
import json, sys, time
workdir, target = sys.argv[1], sys.argv[2]
history = [json.loads(l) for l in open(f"{workdir}/history.jsonl")]
findings = json.load(open(f"{workdir}/findings.json"))
first, last = history[0], history[-1]
lines = [
    "# Skill Guard report",
    "",
    f"- Installed: {time.strftime('%Y-%m-%d %H:%M')}",
    f"- Rounds: {len(history)}",
    f"- Score: {first['score']} ({first['severity']}) -> {last['score']} ({last['severity']})",
    f"- Remaining findings: {last['findings']}",
    "",
]
open(f"{target}/REPORT.md", "w").write("\n".join(lines))
PY
echo "installed $NAME -> $TARGET (score $(python3 -c "import json;print(json.load(open('$WORKDIR/findings.json'))['score'])"))"
