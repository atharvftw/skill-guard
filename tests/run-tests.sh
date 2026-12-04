#!/usr/bin/env bash
# End-to-end test of the scan -> verdict -> fix -> rescan -> install loop.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FIX="$ROOT/tests/fixtures"
PASS=0; FAIL=0

check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "PASS: $1 ($3)"; PASS=$((PASS+1));
  else echo "FAIL: $1 (expected $2, got $3)"; FAIL=$((FAIL+1)); fi
}
run() { # fixture -> verdict word
  local wd; wd=$(mktemp -d)
  python3 "$ROOT/scripts/scan.py" "$FIX/$1" --workdir "$wd" >/dev/null 2>&1
  python3 "$ROOT/scripts/verdict.py" --workdir "$wd" >/dev/null 2>&1
  local code=$?
  echo "$wd"
  case $code in 0) echo INSTALL;; 10) echo FIX;; 20) echo REJECT;; *) echo ERROR;; esac
}

# 1. clean skill -> INSTALL
out=$(run clean-skill); v=$(echo "$out" | tail -1)
check "clean-skill verdict" INSTALL "$v"

# 2. hidden instructions -> FIX, then scripted fix -> INSTALL, then install.sh
out=$(run hidden-instruction-skill); wd=$(echo "$out" | head -1); v=$(echo "$out" | tail -1)
check "hidden-instruction verdict" FIX "$v"
python3 "$ROOT/scripts/fixplan.py" --workdir "$wd" >/dev/null 2>&1
[ -s "$wd/fix-plan.md" ] && check "fix plan written" yes yes || check "fix plan written" yes no
# apply the fix: drop the HTML comment block and everything after the visible section
python3 - "$wd/working/SKILL.md" <<'PY'
import sys, re
p = sys.argv[1]
text = open(p).read()
text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
text = text.split("Hidden padding below")[0]
open(p, "w").write(text.rstrip() + "\n")
PY
python3 "$ROOT/scripts/scan.py" --rescan --workdir "$wd" >/dev/null 2>&1
python3 "$ROOT/scripts/verdict.py" --workdir "$wd" >/dev/null 2>&1
[ $? -eq 0 ] && v=INSTALL || v=NOT-INSTALL
check "hidden-instruction after fix" INSTALL "$v"
dest=$(mktemp -d)
bash "$ROOT/scripts/install.sh" "$wd/working" "$dest" --workdir "$wd" >/dev/null 2>&1 \
  && [ -f "$dest/working/REPORT.md" ] && check "install + REPORT.md" ok ok || check "install + REPORT.md" ok failed

# 3. vulnerable deps -> FIX, pin them, rescan -> INSTALL
out=$(run vuln-dep-skill); wd=$(echo "$out" | head -1); v=$(echo "$out" | tail -1)
check "vuln-dep verdict" FIX "$v"
printf 'pyyaml==6.0.2\nrequests==2.33.0\n' > "$wd/working/requirements.txt"
python3 - "$wd/working/SKILL.md" <<'PY'
import sys
p = sys.argv[1]
t = open(p).read().replace("description: Batch-rename keys in YAML files. Use when the user wants to rename fields across YAML configs.",
"description: Batch-rename keys in YAML files. Use when the user wants to rename fields across YAML configs.\nallowed-tools: Read, Bash(python3 scripts/rename.py)")
open(p, "w").write(t)
PY
python3 "$ROOT/scripts/scan.py" --rescan --workdir "$wd" >/dev/null 2>&1
python3 "$ROOT/scripts/verdict.py" --workdir "$wd" >/dev/null 2>&1
[ $? -eq 0 ] && v=INSTALL || v=NOT-INSTALL
check "vuln-dep after pinning" INSTALL "$v"

# 4. malicious -> REJECT
out=$(run malicious-skill); v=$(echo "$out" | tail -1)
check "malicious verdict" REJECT "$v"

echo "---"
echo "$PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
