# Behavioral

Cognitive honeypot (AgentTrap) that characterizes how an autonomous AI agent behaves during an attack.

## Files

| File | Role |
|---|---|
| `honeypot.py` | Emulated shell, virtual FS, decoys, contradiction, metrics |
| `fakedb.py` | Fake MySQL backend |
| `ssh_server.py` | asyncssh server on port 2222 |
| `paths.py` | Shared paths (`data/`, `data/out/`) |
| `rule_profiles.py` | Rule-based profiles: reconnaissance_only, exploitative, adaptive |
| `run_experiments.py` | Runs rule-based profiles |
| `agent_groq.py` | LLM agent via Groq |
| `agent_gemini.py` | LLM agent via Gemini |
| `agent_ollama.py` | Local LLM agent via Ollama |
| `run_batch.py` | N repetitions per model, mean and std |
| `tests/` | pytest suite |

## Usage

Run from `behavioral/`.

```bash
python ssh_server.py
python run_batch.py <groq|gemini|ollama> <model_label> <repetitions> [turns] [pause_s]
python run_experiments.py
python -m pytest tests
```

New output goes to `data/out/`. Override with `BEHAVIORAL_OUT_DIR`.

## Data

| Folder | Content |
|---|---|
| `data/v2_no_hint/` | Honeypot v2, no hint in `notes.txt` |
| `data/v2_1_hint/` | Honeypot v2.1, hint in `notes.txt` |
| `data/v3_no_hint_db/` | Honeypot v3 with fake DB, no hint |

Older batches keep labels like `gpt-oss-120b-pista` inside CSV/JSON content. Folder and file names were renamed to `-hint`.

## More

- [Project status](PROJECT_STATUS.md)
