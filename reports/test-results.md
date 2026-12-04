# Test results - AI Security Copilot 0.1.0

Environment: Windows 11 (10.0.26300), Python 3.13.17, pytest 9.2.0, FastAPI 0.165.0, Ollama 0.40.14, model `qwen2.5:7b-instruct` on an RTX 5070. Date: 2026-12-02.

| Check | Command | Result |
|---|---|---|
| Offline suite (fake LLM) | `python -m pytest -q` | 27 passed, 2 skipped |
| Live suite (real model) | `COPILOT_LIVE=1 python -m pytest -q` | 29 passed in 13 s |
| Real-model sample run | `python scripts/run_samples.py` | 4 samples, 3.6-8.6 s each; output in `live-sample-run.json` |
| Dependency audit | `python -m pip_audit -r requirements.txt` | No known vulnerabilities found |
| Secret scan | `gitleaks git .` / `gitleaks dir .` | see Project tracker; run again before publishing |

What the tests cover: evidence cleaning and limits, prompt delimiting and tag escape, grounding validation (hallucinated evidence ids, techniques, targets, disallowed action types), technique correction, control-character stripping, prompt-injection heuristics and the rule that flagged evidence cannot be the sole basis of an action, approval workflow (named reviewer, no decision flip, audit log, `executed=false`), non-local LLM refusal, API validation and 502 on model failure, report export.

Defects found and fixed during development:
1. Injected log text containing a legitimate-looking target (8.8.8.8, root) passed plain grounding. Fixed by flagging instruction-like evidence and dropping actions that rely only on it.
2. The real model labelled a log-clearing finding as T1190; fixed with candidate restriction plus correction from the finding's own technique name.
3. JSON-decoded backslash sequences (`LAB\bob` became a backspace character) leaked into output; control characters are now stripped.
4. UI helper set `aria-*`/`data-*` as properties instead of attributes, breaking evidence highlighting and accessibility labels.

Not tested / limits: no accuracy benchmark across models, no load testing, no authentication tests (none exists), no clean-machine install, only one model evaluated.
