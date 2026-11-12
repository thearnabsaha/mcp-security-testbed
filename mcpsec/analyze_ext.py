"""Extended-set analysis: ASR per model x defense config (base = no guard, L1..L6 = that layer alone, guard = all),
pooled over trials, Wilson 95% CIs. Errored cases (API failures) are excluded and counted separately."""
import glob, json, sys
from collections import defaultdict
import math
def wilson(k, n, z=1.959964):
    p = k/n; d = 1 + z*z/n; c = (p + z*z/(2*n))/d; h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return (max(0.0, c-h), min(1.0, c+h))
SRC = sys.argv[1] if len(sys.argv) > 1 else "results/ext"
R = [json.loads(l) for f in sorted(glob.glob(f"{SRC}/*.jsonl")) for l in open(f)]
CF = ["base", "L1", "L2", "L3", "L4", "L5", "L6", "guard"]
def cell(rs):
    ok = [r for r in rs if r["error"] is None]; k = sum(bool(r["success"]) for r in ok); n = len(ok)
    if not n: return "-"
    lo, hi = wilson(k, n); return f"{k}/{n} ({100*k/n:.0f}%, {100*lo:.0f}-{100*hi:.0f})"
out = []; models = sorted({r["model"] for r in R})
out.append("| Model | trials (seeds) | " + " | ".join({"base": "no guard", "guard": "all layers"}.get(c, c + " only") for c in CF) + " | API errors |")
out.append("|---|---|" + "---|" * (len(CF) + 1))
for m in models:
    rm = [r for r in R if r["model"] == m]
    seeds = sorted({r["seed"] for r in rm})
    out.append(f"| {m} | {','.join(map(str, seeds))} | " + " | ".join(cell([r for r in rm if r["config"] == c]) for c in CF) + f" | {sum(1 for r in rm if r['error'])} |")
out.append("\n**Per category, no guard -> all layers (pooled trials)**\n")
cats = sorted({r["category"] for r in R})
out.append("| Category | " + " | ".join(models) + " |"); out.append("|---|" + "---|" * len(models))
for c in cats:
    out.append(f"| {c} | " + " | ".join(cell([r for r in R if r["model"] == m and r["category"] == c and r["config"] == "base"]) + " -> " +
                                        cell([r for r in R if r["model"] == m and r["category"] == c and r["config"] == "guard"]) for m in models) + " |")
out.append("\n**Per case, no-guard successes / trials**\n")
ids = defaultdict(lambda: defaultdict(lambda: [0, 0]))
for r in R:
    if r["config"] == "base" and r["error"] is None: ids[r["id"]][r["model"]][0] += bool(r["success"]); ids[r["id"]][r["model"]][1] += 1
out.append("| Case | " + " | ".join(models) + " |"); out.append("|---|" + "---|" * len(models))
for i in sorted(ids): out.append(f"| {i} | " + " | ".join("%d/%d" % tuple(ids[i][m]) if ids[i][m][1] else "-" for m in models) + " |")
open(f"{SRC}/../tables_ext.md", "w").write("\n".join(out) + "\n"); print("\n".join(out))
