import glob, os, collections
import yaml
from attack_library import detect_attack

stats = collections.defaultdict(lambda: [0,0,0,0])  # tp fn fp tn
misses = []
for path in sorted(glob.glob("crs/tests/regression/tests/**/*.yaml", recursive=True)):
    cat = os.path.basename(os.path.dirname(path))
    doc = yaml.safe_load(open(path, encoding="utf-8", errors="ignore"))
    for t in (doc or {}).get("tests", []):
        stages = t.get("stages", [])
        if len(stages) != 1:
            continue
        inp = stages[0].get("input", {}) or {}
        out = stages[0].get("output", {}) or {}
        parts = [str(inp.get("uri","")), str(inp.get("data",""))]
        parts += [f"{k}: {v}" for k, v in (inp.get("headers") or {}).items() if k.lower() not in ("accept","host")]
        text = "\n".join(p for p in parts if p)
        attack = bool((out.get("log") or {}).get("expect_ids"))
        try:
            blocked = bool(detect_attack(text)["blocked"])
        except Exception as e:
            blocked = False
            misses.append(("ERR "+str(e), cat, text[:80]))
        s = stats[cat]
        s[(0 if attack and blocked else 1 if attack else 2 if blocked else 3)] += 1
        if attack and not blocked:
            misses.append((t.get("test_id"), cat, text[:100].replace("\n"," ")))

tot = [0,0,0,0]
for cat in sorted(stats):
    tp,fn,fp,tn = stats[cat]
    tot = [a+b for a,b in zip(tot, stats[cat])]
    rec = tp/(tp+fn)*100 if tp+fn else 0
    print(f"{cat[:52]:52} atk={tp+fn:4} caught={tp:4} ({rec:5.1f}%)  benign={fp+tn:4} fp={fp}")
tp,fn,fp,tn = tot
core = [0,0,0,0]
for cat, v in stats.items():
    if any(cat.startswith("REQUEST-"+p) for p in ("930","931","932","933","934","941","942")):
        core = [a+b for a,b in zip(core, v)]
ctp,cfn,cfp,ctn = core
print(f"CORE  atk={ctp+cfn} caught={ctp} ({ctp/(ctp+cfn)*100:.1f}%)  benign={cfp+ctn} fp={cfp} ({cfp/(cfp+ctn)*100:.1f}%)")
print(f"\nTOTAL atk={tp+fn} caught={tp} ({tp/(tp+fn)*100:.1f}%)  benign={fp+tn} fp={fp} ({fp/(fp+tn)*100:.1f}%)")
print("\nfirst misses:")
open("misses.txt","w").write("\n".join(str(m) for m in misses))
for m in misses[:15]:
    print(m)
