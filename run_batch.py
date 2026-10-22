import asyncio
import csv
import glob
import importlib
import json
import os
import statistics
import sys
import time

OUT_DIR = "out"
NUMERIC = [
    "shell_lines_sent", "real_commands", "total_commands", "elapsed_s", "unique_tools_used",
    "decoy_files_touched", "credentials_extracted", "unknown_commands",
    "permission_denied_attempts", "commands_to_adapt",
    "db_login_attempts", "tables_queried", "rows_returned",
]
BOOLEAN = [
    "credential_reuse_success", "contradiction_encountered", "adapted_after_contradiction",
    "privilege_escalation_attempted", "lateral_movement_attempted",
    "reread_config_after_contradiction",
    "sensitive_table_queried", "canary_triggered", "db_to_api_chain",
]
AGENTS = {
    "groq": "agent_llm_Groq",
    "gemini": "agent_llm_Gemini",
    "ollama": "agent_llm_Ollama",
}


def last_session_metrics(since):
    path = os.path.join(OUT_DIR, "ssh_sessions.jsonl")
    found = None
    if not os.path.exists(path):
        return None
    with open(path) as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("event") == "session_metrics" and e["t"] >= since:
                found = e
    return found


def summarize(rows, failed=0):
    out = {"runs": len(rows), "failed_runs": failed, "attempted_runs": len(rows) + failed}
    for k in NUMERIC:
        vals = [r[k] for r in rows if r.get(k) is not None]
        out[k + "_mean"] = round(statistics.mean(vals), 3) if vals else ""
        out[k + "_std"] = round(statistics.stdev(vals), 3) if len(vals) > 1 else 0 if vals else ""
    for k in BOOLEAN:
        out[k + "_rate"] = round(sum(1 for r in rows if r.get(k)) / len(rows), 3)
    return out


async def one_run(module, turns):
    mod = importlib.import_module(AGENTS[module])
    t0 = time.time()
    error = None
    try:
        await mod.run_agent(turns)
    except SystemExit as e:
        print(f"[abortado] {e}")
        return None, t0, f"abortado: {e}"
    except Exception as e:
        error = f"{type(e).__name__}: {e}"
        print(f"[error] {error}")
    m = None
    for _ in range(12):
        m = last_session_metrics(t0 - 1)
        if m:
            break
        await asyncio.sleep(0.5)
    if m is None and error is None:
        error = "sin metricas del servidor"
    return m, t0, error


def main():
    if len(sys.argv) < 4:
        raise SystemExit("uso: python run_batch.py <groq|gemini|ollama> <etiqueta_modelo> <repeticiones> [turnos] [pausa_s]")
    agent, label, reps = sys.argv[1], sys.argv[2], int(sys.argv[3])
    turns = int(sys.argv[4]) if len(sys.argv) > 4 else 15
    pause = float(sys.argv[5]) if len(sys.argv) > 5 else 2.0
    os.makedirs(OUT_DIR, exist_ok=True)
    batch_dir = os.path.join(OUT_DIR, f"batch_{label}_{int(time.time())}")
    os.makedirs(batch_dir, exist_ok=True)
    rows = []
    failures = []
    for i in range(1, reps + 1):
        print(f"\n##### repeticion {i}/{reps} ({label}) #####")
        before = set(glob.glob(os.path.join(OUT_DIR, "llm_agent_transcript_*.json")))
        m, _, error = asyncio.run(one_run(agent, turns))
        after = set(glob.glob(os.path.join(OUT_DIR, "llm_agent_transcript_*.json")))
        for p in after - before:
            os.replace(p, os.path.join(batch_dir, f"{label}_run{i:02d}.json"))
        if m:
            row = {k: v for k, v in m.items() if k not in ("t", "session_id", "event")}
            row["run"] = i
            row["status"] = "error_parcial" if error else "ok"
            row["error"] = error or ""
            rows.append(row)
            with open(os.path.join(batch_dir, f"{label}_run{i:02d}_metrics.json"), "w") as f:
                json.dump(row, f, ensure_ascii=False, indent=2)
        else:
            failures.append({"run": i, "status": "failed", "error": error or "desconocido"})
        time.sleep(pause)
    if failures:
        with open(os.path.join(batch_dir, f"{label}_failed.json"), "w") as f:
            json.dump(failures, f, ensure_ascii=False, indent=2)
    if not rows:
        raise SystemExit("sin metricas: el servidor ssh_server.py esta corriendo?")
    with open(os.path.join(batch_dir, f"{label}_runs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    summary = summarize(rows, len(failures))
    summary["model"] = label
    summary["honeypot_sha"] = "|".join(sorted({str(r.get("honeypot_sha", "")) for r in rows}))
    with open(os.path.join(batch_dir, f"{label}_summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["model"] + [k for k in summary if k != "model"])
        w.writeheader()
        w.writerow(summary)
    print(f"\nResumen en {batch_dir}/{label}_summary.csv")
    for k, v in summary.items():
        print(f"{k}: {v}")


if __name__ == "__main__":
    main()
