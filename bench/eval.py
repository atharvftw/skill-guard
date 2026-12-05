import json, os, sys, collections
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))  # run from your bench dir with gt.jsonl and out/
import verdict as V
gt = {json.loads(l)["id"]: json.loads(l) for l in open("gt.jsonl")}
rows = []
for f in os.listdir("out"):
    c = f[:-5]
    try: rep = json.load(open(f"out/{f}"))
    except Exception: continue
    iss = rep.get("issues", []); risk = rep.get("risk_assessment", {})
    findings = [{"id": i.get("id"), "severity": i.get("severity"), "file": (i.get("location") or {}).get("file"),
                 "finding": i.get("finding")} for i in iss]
    root = f"data/skilltrustbench_556_v1_1/cases/{c}"
    score = risk.get("score") or 0
    rej = [x for x in findings if x["id"] in V.REJECT_RULES and V.corroborated(x, root)]
    sev = {x["severity"] for x in findings}
    guard = ("REJECT" if rej else "REVIEW" if score >= 80 else "FIX" if (score > 20 or sev & {"CRITICAL","HIGH","MEDIUM"}) else "INSTALL")
    rows.append((c, gt[c]["judgment"], guard, score, bool(sev & {"CRITICAL","HIGH"}), len(findings)))
def rate(j, pred):
    s = [r for r in rows if r[1] == j]
    return (sum(1 for r in s if pred(r)), len(s))
print("scanned", len(rows), collections.Counter(r[1] for r in rows))
for name, pred in [("any non-INSTALL verdict (Skill Proof gate)", lambda r: r[2] != "INSTALL"),
                   ("REJECT verdict only", lambda r: r[2] == "REJECT"),
                   ("any HIGH/CRITICAL finding", lambda r: r[4]),
                   ("score >= 50", lambda r: r[3] >= 50),
                   ("any finding at all", lambda r: r[5] > 0)]:
    m = rate("malicious", pred); s = rate("suspicious", pred); n = rate("normal", pred)
    print(f"{name}: malicious {m[0]}/{m[1]} = {m[0]/max(m[1],1):.0%} | suspicious {s[0]}/{s[1]} = {s[0]/max(s[1],1):.0%} | normal(FP) {n[0]}/{n[1]} = {n[0]/max(n[1],1):.0%}")
json.dump(rows, open("rows.json", "w"))
