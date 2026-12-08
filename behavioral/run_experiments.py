import csv
import json
import os

from honeypot import Session
from paths import OUT_DIR
from rule_profiles import PROFILES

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

print(f"\nSummary saved to {OUT_DIR}/metrics_summary.csv")
print(f"Per-session logs at {OUT_DIR}/session_<profile>.jsonl")
