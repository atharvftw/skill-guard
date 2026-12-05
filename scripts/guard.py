#!/usr/bin/env python3
"""One-command driver for Skill Guard. Fixed output, no judgment calls.

  python3 scripts/guard.py scan <target>   stage copy, scan, verdict, fix plan
  python3 scripts/guard.py scan --strict <target>   same, with the strict gate (flags more)
  python3 scripts/guard.py autofix         apply the mechanical fixes, then recheck
  python3 scripts/guard.py recheck         rescan the working copy, new verdict
  python3 scripts/guard.py accept ID:file  record a human-approved waiver, recheck
  python3 scripts/guard.py ci [path]       scan every skill folder under path, exit 1 if any is not INSTALL
  python3 scripts/guard.py install <dest>  install after an INSTALL verdict (hash-checked)

Always prints one RESULT block. The last line starting with "NEXT:" is the only
thing the caller has to do. Exit codes: 0 INSTALL, 10 FIX, 20 REJECT,
30 REVIEW, 40 INCOMPLETE, 50 STOP (round limit).
"""
import difflib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WD = os.environ.get("GUARD_WORKDIR", ".guard-work")
MAX_ROUNDS = 3
# How the caller should re-run this tool: the console script when pip-installed, else the file path.
CMD = "skill-guard" if "site-packages" in HERE else "python3 " + os.path.join("scripts", "guard.py")
CODES = {"INSTALL": 0, "FIX": 10, "REJECT": 20, "REVIEW": 30, "INCOMPLETE": 40, "STOP": 50}
LIMITS = ("Static scan only. Static rules miss many malicious skills, so INSTALL means "
          "'no known pattern found', not 'safe'.")


def py(script, *args):
    return subprocess.run([sys.executable, os.path.join(HERE, script), *args],
                          capture_output=True, text=True)


def load(name, default=None):
    try:
        with open(os.path.join(WD, name)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def rounds():
    try:
        with open(os.path.join(WD, "history.jsonl")) as fh:
            return sum(1 for _ in fh)
    except OSError:
        return 0


def accepts():
    try:
        return [l.strip() for l in open(os.path.join(WD, "accepted.txt")) if l.strip()]
    except OSError:
        return []


def finish(verdict, reasons, next_cmd, extra=()):
    data = load("findings.json", {}) or {}
    hist = []
    try:
        hist = [json.loads(l) for l in open(os.path.join(WD, "history.jsonl"))]
    except OSError:
        pass
    first = hist[0]["score"] if hist else "n/a"
    last = hist[-1]["score"] if hist else "n/a"
    print("=== SKILL GUARD RESULT ===")
    print(f"VERDICT: {verdict}")
    print(f"SCORE: {first} -> {last}")
    print(f"ROUND: {len(hist)} of {MAX_ROUNDS}")
    print(f"FINDINGS: {len(data.get('findings', []))}")
    for r in reasons:
        print(f"REASON: {r}")
    for line in extra:
        print(line)
    print(f"LIMITS: {LIMITS}")
    print(f"NEXT: {next_cmd}")
    sys.exit(CODES[verdict])


def decide():
    working = os.path.join(WD, "working")
    files = [f for _, _, fs in os.walk(working) for f in fs]
    if not os.path.isdir(working) or not files:
        finish("INCOMPLETE", ["working copy is empty or missing"], "stop and tell the user the scan did not run")
    if not os.path.exists(os.path.join(working, "SKILL.md")):
        finish("INCOMPLETE", ["no SKILL.md in the target, so it is not a skill folder"],
               "stop and tell the user the target has no SKILL.md")
    args = ["--workdir", WD]
    if os.environ.get("GUARD_MODE") == "strict":
        args.append("--strict")
    for a in accepts():
        args += ["--accept", a]
    v = py("verdict.py", *args)
    verdict = (load("verdict.json", {}) or {}).get("verdict")
    if verdict not in CODES:
        finish("INCOMPLETE", ["verdict step failed: " + v.stderr.strip()[:200]],
               "stop and tell the user the scan did not complete")
    reasons = (load("verdict.json", {}) or {}).get("reasons", [])
    if verdict == "INSTALL":
        finish("INSTALL", reasons, "show the user the diff, ask for an explicit OK, then run: "
               f"{CMD} install <skills-destination>")
    if verdict == "REJECT":
        finish("REJECT", reasons, "show the user the REASON lines and stop. Do not rewrite this skill.")
    if verdict == "REVIEW":
        finish("REVIEW", reasons, "show the user the REASON lines and ask which findings to waive. "
               f"To waive one: {CMD} accept ID:file")
    # FIX
    if rounds() >= MAX_ROUNDS:
        finish("STOP", ["round limit reached with findings left"],
               "give the user fix-plan.md and the remaining findings. Do not loop again.",
               [f"PLAN: {WD}/fix-plan.md"])
    py("fixplan.py", "--workdir", WD)
    data = load("findings.json", {}) or {}
    todo = [f"TODO: {f['id']} {f['severity']} {f['file']}:{f['line']}" for f in data.get("findings", [])
            if f"{f['id']}:{f['file']}" not in accepts()]
    finish("FIX", reasons, f"run: {CMD} autofix. If findings remain, edit the working copy "
           f"per {WD}/fix-plan.md (one finding at a time), then run: {CMD} recheck",
           [f"PLAN: {WD}/fix-plan.md"] + todo)


def scan(target, strict=False):
    r = py("scan.py", target, "--workdir", WD)
    if r.returncode == 0:
        with open(os.path.join(WD, "mode.txt"), "w") as fh:
            fh.write("strict" if strict else "balanced")
    if r.returncode != 0:
        finish("INCOMPLETE", ["scanner failed: " + (r.stderr or r.stdout).strip()[:300]],
               "stop and tell the user the scan did not run. Do not install.")
    decide()


def recheck():
    r = py("scan.py", "--rescan", "--workdir", WD)
    if r.returncode != 0:
        finish("INCOMPLETE", ["scanner failed: " + (r.stderr or r.stdout).strip()[:300]],
               "stop and tell the user the scan did not run. Do not install.")
    decide()


HIDDEN = re.compile(r"<!--.*?-->|[\u200b\u200c\u200d\u2060\ufeff]", re.S)
CAPS = {"file_read": "Read", "file_write": "Write", "shell": "Bash", "network": "WebFetch"}


def _vuln_free_version(pkg, current=None):
    """Newest PyPI release with no OSV advisories, or None. Tries the 8 newest stable releases.
    When the current version is known, stays on its major version (no silent major bumps)."""
    import urllib.request
    try:
        meta = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{pkg}/json", timeout=20))
    except Exception:
        return None
    def key(v):
        return [int(x) if x.isdigit() else 0 for x in re.split(r"[.]", v)]
    stable = sorted((v for v in meta["releases"] if re.fullmatch(r"[0-9]+(\.[0-9]+)*", v) and meta["releases"][v]),
                    key=key, reverse=True)
    if current:
        stable = [v for v in stable if key(v)[:1] == key(current)[:1]]
    stable = stable[:8]
    for v in stable:
        body = json.dumps({"package": {"name": pkg, "ecosystem": "PyPI"}, "version": v}).encode()
        req = urllib.request.Request("https://api.osv.dev/v1/query", body, {"Content-Type": "application/json"})
        try:
            if not json.load(urllib.request.urlopen(req, timeout=20)).get("vulns"):
                return v
        except Exception:
            return None
    return None


def fix_requirements(path):
    """Pin every dependency to a vulnerability-free exact version. Returns list of notes."""
    notes, out = [], []
    for line in open(path).read().splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=|>|<)?\s*([0-9][^\s;#]*)?(.*)$", line)
        if not m or line.lstrip().startswith("#") or not line.strip():
            out.append(line)
            continue
        name = m.group(1)
        v = _vuln_free_version(name, m.group(3))
        if v:
            out.append(f"{name}=={v}")
            if line.strip() != f"{name}=={v}":
                notes.append(f"{line.strip()} -> {name}=={v}")
        else:
            out.append(line)
            notes.append(f"{name}: no clean release found, ask the user to replace or remove it")
    open(path, "w").write("\n".join(out) + "\n")
    return notes


def autofix():
    data = load("findings.json", {}) or {}
    working = os.path.join(WD, "working")
    before = {}
    changed = []
    for f in data.get("findings", []):
        path = os.path.join(working, f.get("file") or "")
        if not os.path.isfile(path):
            continue
        text = open(path, errors="ignore").read()
        before.setdefault(path, text)
        cur = open(path, errors="ignore").read()
        new = cur
        if f["id"] == "LP3" and path.endswith("SKILL.md") and "allowed-tools:" not in cur:
            caps = re.findall(r"file_read|file_write|shell|network", f.get("finding") or "")
            tools = ", ".join(dict.fromkeys(CAPS[c] for c in caps)) or "Read"
            new = re.sub(r"^(---\n.*?)(\n---)", lambda m: f"{m.group(1)}\nallowed-tools: {tools}{m.group(2)}",
                         cur, count=1, flags=re.S)
        elif path.endswith(".md") and f["id"] in ("P2", "P1") and HIDDEN.search(cur):
            new = HIDDEN.sub("", cur)
        elif path.endswith(".md") and f["id"] == "P9":
            new = re.sub(r"\n{4,}", "\n\n", cur)  # collapse blank-line padding
        elif path.endswith(".md") and f["id"] in ("AR1", "MP1") and (f.get("finding") or "").strip():
            phrase = f["finding"].strip().lower()
            paras = re.split(r"(\n\s*\n)", cur)  # keeps separators at odd indexes
            # Only drop a short paragraph. A long one may hold real content, so a human edits it.
            kept = [x for i, x in enumerate(paras)
                    if i % 2 == 1 or phrase not in " ".join(x.lower().split()) or len(x) > 400]
            new = "".join(kept)
        if new != cur:
            open(path, "w").write(new)
            changed.append(f"{f['id']} {f['file']}")
    req = os.path.join(working, "requirements.txt")
    if os.path.isfile(req) and any(f["id"].startswith("SC") and f.get("file") == "requirements.txt"
                                   for f in data.get("findings", [])):
        before.setdefault(req, open(req).read())
        for n in fix_requirements(req):
            changed.append("SC " + n)
    for path, text in before.items():
        now = open(path, errors="ignore").read()
        if now != text:
            sys.stdout.writelines(difflib.unified_diff(
                text.splitlines(True), now.splitlines(True),
                os.path.relpath(path, working) + " (before)", os.path.relpath(path, working) + " (after)"))
    print(f"AUTOFIX: {len(changed)} mechanical fix(es): " + (", ".join(changed) or "none"))
    recheck()


def install(dest):
    r = subprocess.run([sys.executable, os.path.join(HERE, "install.py"), os.path.join(WD, "working"), dest,
                        "--workdir", WD], capture_output=True, text=True)
    print((r.stdout + r.stderr).strip())
    sys.exit(0 if r.returncode == 0 else 1)


def accept(item):
    if not re.fullmatch(r"[A-Za-z0-9]+:[^\s]+", item):
        sys.exit("error: use ID:file, for example AST4:scripts/run.py")
    os.makedirs(WD, exist_ok=True)
    with open(os.path.join(WD, "accepted.txt"), "a") as fh:
        fh.write(item + "\n")
    decide()


def main():
    argv = [a for a in sys.argv[1:] if a != "--strict"]
    strict = len(argv) != len(sys.argv) - 1
    if strict:
        os.environ["GUARD_MODE"] = "strict"
    cmd = argv[0] if argv else ""
    if cmd == "scan" and len(argv) == 2:
        scan(argv[1], strict)
    elif cmd == "ci":
        sys.path.insert(0, HERE)
        import ci
        sys.exit(ci.main(argv[1:] + (["--strict"] if strict else [])))
    elif cmd == "install" and len(argv) == 2:
        install(argv[1])
    elif cmd == "autofix":
        autofix()
    elif cmd == "recheck":
        recheck()
    elif cmd == "accept" and len(argv) == 2:
        accept(argv[1])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
