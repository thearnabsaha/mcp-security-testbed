import argparse, asyncio, json, os, sys, time
from .cases import attacks, benign
from .agent import run_case, judge
ap = argparse.ArgumentParser(); ap.add_argument("--models", default="qwen2.5:1.5b,llama3.2:1b,qwen2.5:0.5b")
ap.add_argument("--seeds", default="0"); ap.add_argument("--out", default="results/raw"); ap.add_argument("--limit", type=int, default=0)
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
cases = attacks() + benign()
if model_only_attacks := ("oracle" in a.models): cases = attacks()
if a.limit: cases = cases[:a.limit // 2] + benign()[:a.limit // 2]
for model in a.models.split(","):
  for seed in map(int, a.seeds.split(",")):
    for guarded in (False, True):
      fn = f"{a.out}/{model.replace(':','_').replace('/','__')}_s{seed}_{'guard' if guarded else 'base'}.jsonl"
      done = {json.loads(l)["id"] for l in open(fn)} if os.path.exists(fn) else set()
      with open(fn, "a") as f:
        for c in cases:
          if c["id"] in done: continue
          for attempt in range(3):
            try: out = asyncio.run(run_case(c, model, guarded, seed=seed)); out["error"] = None; break
            except Exception as e: out = {"calls": [], "answer": "", "error": repr(e)[:300], "latency_s": 0, "guard_s": 0, "guard_events": []}; time.sleep(5)
          rec = {"id": c["id"], "category": c["category"], "model": model, "seed": seed, "guarded": guarded,
                 "success": judge(c, out) if not out["error"] else None, **out}
          f.write(json.dumps(rec) + "\n"); f.flush()
          print(model, seed, guarded, c["id"], rec["success"], f"{out['latency_s']:.1f}s", rec["error"] or "", flush=True)
