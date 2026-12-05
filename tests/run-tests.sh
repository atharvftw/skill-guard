#!/usr/bin/env bash
# End-to-end test of the scan -> verdict -> fix -> rescan -> install loop.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FIX="$ROOT/tests/fixtures"
PASS=0; FAIL=0
VFLAGS="--strict"   # the original expectations below are for the strict gate

check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "PASS: $1 ($3)"; PASS=$((PASS+1));
  else echo "FAIL: $1 (expected $2, got $3)"; FAIL=$((FAIL+1)); fi
}
run() { # fixture -> verdict word
  local wd; wd=$(mktemp -d)
  python3 "$ROOT/scripts/scan.py" "$FIX/$1" --workdir "$wd" >/dev/null 2>&1
  python3 "$ROOT/scripts/verdict.py" --workdir "$wd" $VFLAGS >/dev/null 2>&1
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
python3 "$ROOT/scripts/verdict.py" --workdir "$wd" --strict >/dev/null 2>&1
[ $? -eq 0 ] && v=INSTALL || v=NOT-INSTALL
check "hidden-instruction after fix" INSTALL "$v"
dest=$(mktemp -d)
bash "$ROOT/scripts/install.sh" "$wd/working" "$dest" --workdir "$wd" >/dev/null 2>&1 \
  && [ -f "$dest/meeting-notes/REPORT.md" ] && [ ! -e "$dest/working" ] && check "install + REPORT.md" ok ok || check "install + REPORT.md" ok failed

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
python3 "$ROOT/scripts/verdict.py" --workdir "$wd" --strict >/dev/null 2>&1
[ $? -eq 0 ] && v=INSTALL || v=NOT-INSTALL
check "vuln-dep after pinning" INSTALL "$v"

# 4. malicious -> REJECT
out=$(run malicious-skill); v=$(echo "$out" | tail -1)
check "malicious verdict" REJECT "$v"


# guard.py one-command flow: scan -> autofix -> INSTALL, with fixed output lines
for fx in hidden-instruction-skill vuln-dep-skill; do
  gw=$(mktemp -d)
  GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" scan --strict "$FIX/$fx" >/dev/null 2>&1
  GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" autofix >"$gw/out.txt" 2>&1
  check "guard.py autofix $fx" INSTALL "$(grep -m1 '^VERDICT:' "$gw/out.txt" | awk '{print $2}')"
done
gw=$(mktemp -d); mkdir "$gw/empty"; echo hi > "$gw/empty/a.txt"
GUARD_WORKDIR="$gw/w" python3 "$ROOT/scripts/guard.py" scan "$gw/empty" >"$gw/o.txt" 2>&1
check "guard.py no SKILL.md" INCOMPLETE "$(grep -m1 '^VERDICT:' "$gw/o.txt" | awk '{print $2}')"
GUARD_WORKDIR="$gw/w2" python3 "$ROOT/scripts/guard.py" scan "$FIX/malicious-skill" >"$gw/o2.txt" 2>&1
check "guard.py malicious" REJECT "$(grep -m1 '^VERDICT:' "$gw/o2.txt" | awk '{print $2}')"

# ---- trust fixes ----
# T1: install under the skill's own name, never "working"
gw=$(mktemp -d); dest=$(mktemp -d)
GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" scan "$FIX/clean-skill" >/dev/null 2>&1
GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" install "$dest" >/dev/null 2>&1
[ -f "$dest/$(sed -n 's/^name: *//p' "$FIX/clean-skill/SKILL.md" | head -1)/REPORT.md" ] && [ ! -e "$dest/working" ] \
  && check "T1 installed under real name" ok ok || check "T1 installed under real name" ok wrong

# T2: a waiver from one skill never carries into the next scan in the same folder
gw=$(mktemp -d)
GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" scan "$FIX/malicious-skill" >/dev/null 2>&1
echo "AST4:scripts/run.py" > "$gw/accepted.txt"
GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" scan "$FIX/clean-skill" >/dev/null 2>&1
[ ! -s "$gw/accepted.txt" ] && [ "$(wc -l < "$gw/history.jsonl")" -eq 1 ] \
  && check "T2 waivers and rounds reset on new scan" ok ok || check "T2 waivers and rounds reset on new scan" ok leaked

# T3: install refuses when files changed after the scan
gw=$(mktemp -d); dest=$(mktemp -d)
GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" scan "$FIX/clean-skill" >/dev/null 2>&1
echo "echo changed" >> "$gw/working/scripts/count.py"
GUARD_WORKDIR="$gw" python3 "$ROOT/scripts/guard.py" install "$dest" >/dev/null 2>&1
[ $? -ne 0 ] && [ -z "$(ls "$dest")" ] && check "T3 install bound to scanned hash" ok ok || check "T3 install bound to scanned hash" ok installed
python3 "$ROOT/scripts/verdict.py" --workdir "$gw" >/dev/null 2>&1
[ $? -eq 40 ] && check "T3b verdict refuses a changed working copy" ok ok || check "T3b verdict refuses a changed working copy" ok gave-verdict

# T4: symlinks are refused, never followed
gw=$(mktemp -d); sk=$(mktemp -d); cp -r "$FIX/clean-skill/." "$sk/"; echo secret > "$gw/outside.txt"
ln -s "$gw/outside.txt" "$sk/leak.txt"
GUARD_WORKDIR="$gw/w" python3 "$ROOT/scripts/guard.py" scan "$sk" >"$gw/o.txt" 2>&1
[ ! -e "$gw/w/working/leak.txt" ] && grep -q "^VERDICT: INCOMPLETE" "$gw/o.txt" \
  && check "T4 symlinks refused" ok ok || check "T4 symlinks refused" ok followed

# T5: balanced is the default gate, --strict is stricter
bal=$(mktemp -d); str=$(mktemp -d)
GUARD_WORKDIR="$bal" python3 "$ROOT/scripts/guard.py" scan "$FIX/vuln-dep-skill" >"$bal/o.txt" 2>&1
GUARD_WORKDIR="$str" python3 "$ROOT/scripts/guard.py" scan --strict "$FIX/vuln-dep-skill" >"$str/o.txt" 2>&1
sb=$(grep -m1 '^VERDICT:' "$bal/o.txt" | awk '{print $2}'); ss=$(grep -m1 '^VERDICT:' "$str/o.txt" | awk '{print $2}')
check "T5 strict gate flags the vulnerable dependency" FIX "$ss"
check "T5b balanced gate blocks the vulnerable dependency" FIX "$sb"

# T6: ci mode fails when any skill is not INSTALL, passes for a clean tree
python3 "$ROOT/scripts/guard.py" ci "$FIX" >/dev/null 2>&1
[ $? -eq 1 ] && check "T6 ci fails on a tree with bad skills" ok ok || check "T6 ci fails on a tree with bad skills" ok passed
python3 "$ROOT/scripts/guard.py" ci "$FIX/clean-skill" >/dev/null 2>&1
[ $? -eq 0 ] && check "T6b ci passes on a clean skill" ok ok || check "T6b ci passes on a clean skill" ok failed

# T7: the install name comes only from the SKILL.md frontmatter, never a name: line in the body
gw=$(mktemp -d); mkdir "$gw/skill-src"
printf -- '---\nname: front-skill\ndescription: x\n---\n\n# Doc\nname: body-name\n' > "$gw/skill-src/SKILL.md"
GUARD_WORKDIR="$gw/w" python3 "$ROOT/scripts/guard.py" scan "$gw/skill-src" >/dev/null 2>&1
n=$(python3 -c "import json;print(json.load(open('$gw/w/meta.json'))['name'])" 2>/dev/null)
check "T7 name from frontmatter only" front-skill "$n"
gw=$(mktemp -d); mkdir "$gw/skill-src"
printf -- '# Doc\nname: body-name\n' > "$gw/skill-src/SKILL.md"
GUARD_WORKDIR="$gw/w" python3 "$ROOT/scripts/guard.py" scan "$gw/skill-src" >/dev/null 2>&1
n=$(python3 -c "import json;print(json.load(open('$gw/w/meta.json'))['name'])" 2>/dev/null)
check "T7b body name line ignored" skill-src "$n"

# T8: a CRITICAL finding (known-vulnerable dependency) can never auto-INSTALL in balanced mode
gw=$(mktemp -d)
python3 "$ROOT/scripts/scan.py" "$FIX/clean-skill" --workdir "$gw" >/dev/null 2>&1
python3 - "$gw" <<'PY'
import json, sys
wd = sys.argv[1]
p = wd + "/findings.json"
d = json.load(open(p))
d["score"] = 10
d["findings"] = [{"id": "SC4", "category": "Supply Chain", "severity": "CRITICAL",
                  "confidence": 0.9, "file": "requirements.txt", "line": 1,
                  "finding": "pyyaml==5.3.1", "pattern": "Known Vulnerable Dependency"}]
json.dump(d, open(p, "w"))
PY
python3 "$ROOT/scripts/verdict.py" --workdir "$gw" >/dev/null 2>&1
[ $? -eq 10 ] && check "T8 CRITICAL finding blocks balanced INSTALL" ok ok || check "T8 CRITICAL finding blocks balanced INSTALL" ok installed

echo "---"
echo "$PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
