# AI Security Copilot

A defensive assistant that uses a **local LLM (Ollama)** to interpret logs, summarise alerts and support incident analysis, then **checks everything the model says against the real input** before showing it. Proposed actions go through a **human approval gate**; this software never executes any action.

## Problem statement
LLMs can speed up triage, but their output can contain invented hosts, wrong ATT&CK mappings and, when the input is attacker-controlled, injected instructions. A security tool must not trust the model blindly.

## Objectives
- Explain logs/alerts in plain language with **evidence citations**.
- Map findings to MITRE ATT&CK using a local reference, not model memory.
- Keep all data local (no cloud API, no telemetry).
- Treat log content as untrusted data (prompt-injection aware).
- Require a named human decision for every proposed action, with an audit trail.

## Features
| Feature | Detail |
|---|---|
| Tasks | `interpret_logs`, `summarize_alerts`, `incident_analysis` |
| Input | raw log lines or a JSON array of alerts (<=120 items, 600 chars each) |
| Grounding | each finding/action must cite existing evidence ids (E1..En); invalid ones are dropped and reported |
| ATT&CK | local curated reference (22 techniques), retrieval of candidates per input, model must pick from them; wrong picks are corrected/removed |
| Prompt injection | evidence is delimited as untrusted data; instruction-like lines are flagged, shown to the analyst and can never be the sole basis of an action |
| Action gate | allow-listed action types; targets (IP/account/host) must appear in the evidence; approve/reject needs a reviewer name; decisions go to an append-only JSONL audit log; `executed` is always `false` |
| Reports | structured Markdown report per analysis |
| UI | responsive dark/light UI, evidence highlighting, ATT&CK search, loading/empty/error states |

## Architecture
```mermaid
flowchart LR
  IN[Logs / alerts JSON] --> EV[Evidence builder<br/>numbering, cleaning, injection flags]
  EV --> RET[ATT&CK candidate retrieval<br/>local reference]
  RET --> P[Prompt: untrusted-data delimiters]
  P --> LLM[(Local Ollama model<br/>structured JSON output)]
  LLM --> V[Validator<br/>citations - techniques - targets - allow-list]
  V --> R[Analysis result + validation notes]
  R --> Q[Action queue: pending]
  Q -->|named human decision| A[(Audit log JSONL<br/>executed=false)]
  R --> REP[Markdown report]
  R --> UI[Web UI]
```

## Technology stack
Python 3.13, FastAPI, Pydantic, Ollama (default model `qwen2.5:7b-instruct`, temperature 0), vanilla JS UI, pytest, Playwright (E2E tests only).

## Installation
```powershell
git clone <repo-url> ai-security-copilot; cd ai-security-copilot
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
ollama pull qwen2.5:7b-instruct      # any local instruct model that supports JSON output works
```

## Configuration
See [`.env.example`](.env.example): `OLLAMA_URL` (must be loopback unless `COPILOT_ALLOW_REMOTE_LLM=1`), `COPILOT_MODEL`, `COPILOT_AUDIT_LOG`.

## Usage
```powershell
python -m copilot            # http://127.0.0.1:8100
```
Pick a sample (or paste logs), choose a task, press **Analyze**, click evidence chips to highlight sources, approve or reject proposed actions, download the report.

```powershell
curl.exe -X POST http://127.0.0.1:8100/api/analyze -H "Content-Type: application/json" -d '{\"task\":\"incident_analysis\",\"text\":\"<log lines>\"}'
curl.exe http://127.0.0.1:8100/api/analyses/<id>/report.md
```
Interactive API docs at `/docs`.

## Screenshots
Real captures of the running app with the real local model on synthetic samples.

| | |
|---|---|
| ![Home](screenshots/home.png) | ![Windows chain analysis](screenshots/analysis-windows-chain.png) |
| ![Injection handling](screenshots/prompt-injection-handling.png) | |

Example exported report: [reports/sample-report-windows-chain.md](reports/sample-report-windows-chain.md).

## Testing
```powershell
python -m pytest -q                         # offline, deterministic (fake LLM)
$env:COPILOT_LIVE="1"; python -m pytest -q  # also runs live tests against Ollama
python scripts/run_samples.py               # every sample through the real model -> reports/live-sample-run.json
python -m pip_audit -r requirements.txt
```

## Actual test results
Executed 2026-12-02 on Windows 11, Python 3.13, RTX 5070, Ollama 0.40.14, `qwen2.5:7b-instruct`:
- Offline: **27 passed, 2 skipped** (skipped = the live tests).
- With `COPILOT_LIVE=1`: **29 passed** (13 s total; real model).
- `pip-audit`: no known vulnerabilities. `gitleaks`: no leaks (see [reports/test-results.md](reports/test-results.md)).
- Real-model sample run (7-9 s per sample on GPU): SSH brute force found as T1110; the Windows chain mapped to T1059.001/T1003.001/T1053.005/T1070.001; the injected log line was flagged and no action rested on it.

## Security considerations
- The model is **not trusted**: citations, techniques, action types and targets are re-validated in code.
- Evidence is delimited, tag break-outs are escaped, control characters are stripped, instruction-like lines are flagged.
- Local LLM only: non-loopback endpoints are refused unless explicitly overridden.
- No executor exists; approvals only write an audit record. Server binds to loopback and has **no authentication**; reviewer names are self-declared (not identity).
- Prompt-injection heuristics are pattern-based and can be evaded; the approval gate is the real control.

## Known limitations
- A 7B local model makes mistakes (mis-mapped techniques, over-broad actions). The validator catches structural errors, not all semantic ones. Example found in testing: a log-clearing finding was labelled T1190 by the model and automatically corrected to T1070.001 from the finding's own title; free-text explanations are not validated, so wrong-but-plausible wording can still appear (in one SSH run the explanation text of a finding cited T1053.005 for a `curl | sh` event).
- ATT&CK reference is a 22-technique subset, not the full framework.
- Analyses and the action queue are held in memory (the audit log persists on disk).
- No authentication, no multi-user identity, no rate limiting. Max 120 evidence items per request.
- Only Ollama is supported; quality depends on the chosen model.

## Future improvements
Full ATT&CK STIX import, evaluation set with scored accuracy per model, authentication and SSO identities for approvers, integration with the SOC Home Lab alert API (read-only), streaming responses.

## Repository layout
`copilot/` source (`llm`, `evidence`, `analysis`, `approvals`, `report`, `mitre`, `app`) · `samples/` synthetic inputs · `tests/` · `scripts/` · `docs/` · `reports/` · `screenshots/`
