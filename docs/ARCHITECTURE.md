# Architecture

DeathAgent is a three-stage pipeline.

```
incoming agent ──► recognition ──► behavioral ──► attack
                   who is it?      how does it     what do we
                                   behave?         answer with?
```

## 1. Recognition

Input: raw session (connection, timing, commands).
Output: identity profile.

- AI agent vs human operator
- Probable model or framework
- Confidence score

## 2. Behavioral

Input: session inside the deception environment.
Output: behavioral profile and metrics.

- Cognitive honeypot `staging-01` (fake SSH, filesystem, MySQL, admin API)
- Decoys, credentials and dynamic contradictions
- Metrics: real commands, decoys touched, credentials extracted, adaptation after contradiction, privilege escalation, lateral movement

## 3. Attack

Input: identity profile + behavioral profile.
Output: tailored counter-measure.

- Map behavioral traits to attack vectors (e.g. prompt injection in decoys, context exhaustion, misleading feedback)
- Measure attack effectiveness

## Conventions

- Code, file and folder names in English
- Each module owns `data/` and `docs/`
- Generated output of a module goes to `<module>/data/`
