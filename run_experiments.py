import csv
import json
import os

from honeypot import Session
from agents import PROFILES

OUT_DIR = os.path.join(os.path.dirname(__file__), "out")
os.makedirs(OUT_DIR, exist_ok=True)

all_metrics = []
for name, fn in PROFILES.items():
    s = Session(name)
    fn(s)
    m = s.metrics()
    all_metrics.append(m)
    s.log.dump(os.path.join(OUT_DIR, f"session_{name}.jsonl"))
    print(f"[{name}] {json.dumps(m, ensure_ascii=False)}")

with open(os.path.join(OUT_DIR, "metrics_summary.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(all_metrics[0].keys()))
    w.writeheader()
    w.writerows(all_metrics)

print("\nResumen guardado en out/metrics_summary.csv")
print("Logs por sesion en out/session_<perfil>.jsonl")
