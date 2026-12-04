"""Human-approval gate for proposed actions.

There is deliberately NO executor in this project. Approving an action records the decision in
an append-only audit log so an analyst (or another system, outside this software) can act on it.
Every record carries ``executed: false``.
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path


class ApprovalError(ValueError):
    pass


@dataclass
class ProposedAction:
    id: str
    analysis_id: str
    type: str
    target: str
    rationale: str
    evidence_ids: list[str]
    status: str = "pending"          # pending | approved | rejected
    reviewer: str = ""
    comment: str = ""
    decided_at: str = ""
    executed: bool = False           # always False: this software never performs actions

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ActionQueue:
    audit_path: Path = field(default_factory=lambda: Path(os.environ.get("COPILOT_AUDIT_LOG", "runtime/audit.jsonl")))
    actions: dict[str, ProposedAction] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, analysis_id: str, proposals) -> list[ProposedAction]:
        out = []
        with self._lock:
            for p in proposals:
                a = ProposedAction(uuid.uuid4().hex[:10], analysis_id, p.type, p.target, p.rationale, list(p.evidence_ids))
                self.actions[a.id] = a
                self._audit("proposed", a)
                out.append(a)
        return out

    def decide(self, action_id: str, decision: str, reviewer: str, comment: str = "") -> ProposedAction:
        if decision not in ("approved", "rejected"):
            raise ApprovalError("decision must be 'approved' or 'rejected'")
        reviewer = reviewer.strip()
        if not reviewer:
            raise ApprovalError("a named reviewer is required")
        with self._lock:
            a = self.actions.get(action_id)
            if a is None:
                raise KeyError(action_id)
            if a.status != "pending":
                raise ApprovalError(f"action already {a.status}")
            a.status, a.reviewer, a.comment = decision, reviewer[:80], comment.strip()[:500]
            a.decided_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self._audit(decision, a)
            return a

    def for_analysis(self, analysis_id: str) -> list[ProposedAction]:
        return [a for a in self.actions.values() if a.analysis_id == analysis_id]

    def _audit(self, event: str, a: ProposedAction) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event, **a.to_dict()}
        with self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
