"""FastAPI application for the AI Security Copilot."""
from __future__ import annotations

import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, mitre
from .analysis import TASKS, analyze
from .approvals import ActionQueue, ApprovalError
from .evidence import InputError, build_evidence
from .llm import LLMClient, LLMError, OllamaClient
from .report import build_report

STATIC = Path(__file__).parent / "static"
SAMPLES = Path(__file__).resolve().parent.parent / "samples"
MAX_STORED = 200


class AnalyzeRequest(BaseModel):
    task: Literal["interpret_logs", "summarize_alerts", "incident_analysis"] = "incident_analysis"
    text: str = Field(min_length=1, max_length=120_000)


class DecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    reviewer: str = Field(min_length=1, max_length=80)
    comment: str = Field(default="", max_length=500)


def create_app(llm: LLMClient | None = None, audit_path: Path | None = None) -> FastAPI:
    app = FastAPI(title="AI Security Copilot", version=__version__)
    llm = llm or OllamaClient()
    queue = ActionQueue(audit_path=audit_path) if audit_path else ActionQueue()
    store: dict[str, dict] = {}

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "llm": llm.health()}

    @app.get("/api/tasks")
    def tasks():
        return [{"id": k, "description": v} for k, v in TASKS.items()]

    @app.get("/api/samples")
    def samples():
        return [{"name": p.stem, "text": p.read_text(encoding="utf-8")} for p in sorted(SAMPLES.glob("*.txt"))]

    @app.get("/api/mitre")
    def mitre_search(q: str = "", limit: int = 10):
        return [{**t, "url": mitre.url(t["id"])} for t in mitre.search(q, max(1, min(limit, 50)))]

    @app.post("/api/analyze")
    def run_analysis(req: AnalyzeRequest):
        try:
            evidence = build_evidence(req.text)
        except InputError as exc:
            raise HTTPException(422, str(exc))
        try:
            res = analyze(llm, req.task, evidence)
        except LLMError as exc:
            raise HTTPException(502, f"Local model unavailable or invalid response: {exc}")
        aid = uuid.uuid4().hex[:10]
        actions = queue.add(aid, res.proposals)
        if len(store) >= MAX_STORED:
            store.pop(next(iter(store)))
        store[aid] = {"result": res, "evidence": evidence,
                      "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        return {"id": aid, "created": store[aid]["created"], "result": asdict(res),
                "evidence": [asdict(e) for e in evidence], "actions": [a.to_dict() for a in actions]}

    def _get(aid: str) -> dict:
        rec = store.get(aid)
        if rec is None:
            raise HTTPException(404, "analysis not found")
        return rec

    @app.get("/api/analyses/{aid}")
    def get_analysis(aid: str):
        rec = _get(aid)
        return {"id": aid, "created": rec["created"], "result": asdict(rec["result"]),
                "evidence": [asdict(e) for e in rec["evidence"]],
                "actions": [a.to_dict() for a in queue.for_analysis(aid)]}

    @app.post("/api/actions/{action_id}/decision")
    def decide(action_id: str, req: DecisionRequest):
        try:
            return queue.decide(action_id, req.decision, req.reviewer, req.comment).to_dict()
        except KeyError:
            raise HTTPException(404, "action not found")
        except ApprovalError as exc:
            raise HTTPException(409, str(exc))

    @app.get("/api/analyses/{aid}/report.md", response_class=PlainTextResponse)
    def report(aid: str):
        rec = _get(aid)
        return build_report(aid, rec["result"], rec["evidence"], queue.for_analysis(aid), rec["created"])

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    return app


def _default_app() -> FastAPI:
    return create_app()


app = _default_app()
