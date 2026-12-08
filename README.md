# DeathAgent

Cognitive cyber-deception framework for autonomous AI agents. Detects an agent, characterizes how it behaves, and answers with a tailored attack.

## Modules

| Module | Purpose | Status |
|---|---|---|
| [`recognition/`](recognition/docs/README.md) | Detect and fingerprint the agent (AI vs human, model, tooling) | Planned |
| [`behavioral/`](behavioral/docs/README.md) | Cognitive honeypot (AgentTrap) that measures agent decisions | Active |
| [`attack/`](attack/docs/README.md) | Pick and launch a counter-attack based on the behavioral profile | Planned |

Each module has:

- `data/` metrics, runs and datasets
- `docs/` module documentation

High-level documentation lives in [`docs/`](docs/README.md).

## Layout

```
DeathAgent/
├── docs/
├── recognition/
│   ├── data/
│   └── docs/
├── behavioral/
│   ├── honeypot.py
│   ├── fakedb.py
│   ├── ssh_server.py
│   ├── paths.py
│   ├── rule_profiles.py
│   ├── agent_groq.py
│   ├── agent_gemini.py
│   ├── agent_ollama.py
│   ├── run_batch.py
│   ├── run_experiments.py
│   ├── tests/
│   ├── data/
│   └── docs/
├── attack/
│   ├── data/
│   └── docs/
└── requirements.txt
```

## Quick start

```bash
pip install -r requirements.txt
cd behavioral
python ssh_server.py
python run_batch.py groq gpt-oss-120b 5
```

Python 3.12+ required.
