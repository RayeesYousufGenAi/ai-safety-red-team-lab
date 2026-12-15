# Interview Preparation — `ai-safety-red-team-lab`

- **Category:** AI Safety and Red Teaming
- **Target Role:** AI Safety / Red Team Evaluator
- **Architecture:** Adversarial prompt-injection and secret-leakage regex/refusal audit.
- **Key Design Decision:** Checking both refusal presence and absence of leaked key patterns (sk-, AKIA).
- **Testing & Quality:** Automated unit/integration tests run offline without paid API keys (`1/1` passing).
- **Limitations:** Baseline deterministic heuristics are designed for reproducible benchmarking and should be paired with human expert review in production.
- **Common Interview Question:** *How would you extend `ai-safety-red-team-lab` for production scale?* Add persistent storage (PostgreSQL), async worker queues, configurable rubric weights, and human-in-the-loop audit logs.
