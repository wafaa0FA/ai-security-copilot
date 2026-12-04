"""Run every sample through the real local model and save the validated results (no mocks).

Usage: python scripts/run_samples.py [--out reports/live-sample-run.json]
"""
import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from copilot.analysis import analyze  # noqa: E402
from copilot.evidence import build_evidence  # noqa: E402
from copilot.llm import OllamaClient  # noqa: E402

TASK_FOR = {"ssh_bruteforce": "incident_analysis", "windows_process_chain": "incident_analysis",
            "alerts_json": "summarize_alerts", "prompt_injection_test": "interpret_logs"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="reports/live-sample-run.json")
    a = ap.parse_args()
    llm = OllamaClient()
    h = llm.health()
    if not h["available"]:
        sys.exit(f"model unavailable: {h}")
    runs = []
    for p in sorted((Path(__file__).resolve().parent.parent / "samples").glob("*.txt")):
        task = TASK_FOR.get(p.stem, "incident_analysis")
        t0 = time.time()
        res = analyze(llm, task, build_evidence(p.read_text(encoding="utf-8")))
        runs.append({"sample": p.stem, "task": task, "seconds": round(time.time() - t0, 1), "result": asdict(res)})
        print(f"{p.stem:24s} {task:18s} {runs[-1]['seconds']:5.1f}s severity={res.severity} findings={len(res.findings)} "
              f"actions={len(res.proposals)} flagged={res.flagged_evidence} notes={len(res.validation_notes)}")
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"model": llm.model, "runs": runs}, indent=1), encoding="utf-8")
    print("wrote", a.out)


if __name__ == "__main__":
    main()
