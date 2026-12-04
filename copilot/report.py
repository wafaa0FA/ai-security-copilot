"""Structured Markdown incident report from an analysis and its action decisions."""
from __future__ import annotations

from .approvals import ProposedAction
from .analysis import AnalysisResult
from .evidence import Evidence


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def build_report(analysis_id: str, res: AnalysisResult, evidence: list[Evidence], actions: list[ProposedAction],
                 generated_at: str) -> str:
    L = [f"# Security analysis report `{analysis_id}`", "",
         f"- Generated: {generated_at}", f"- Task: {res.task}", f"- Model: {res.model} (local, AI-generated; review required)",
         f"- Severity: **{res.severity}**  |  Confidence: **{res.confidence}**", "", "## Summary", "", res.summary or "_No summary._", "",
         "## Findings", ""]
    if not res.findings:
        L.append("_No validated findings._")
    for i, f in enumerate(res.findings, 1):
        tech = f" - [{f.technique_id} {f.technique_name}]({f.mitre_url}) ({f.tactic})" if f.technique_id else ""
        L += [f"### {i}. {f.title}{tech}", "", f.explanation, "", f"Evidence: {', '.join(f.evidence_ids)}", ""]
    L += ["## Proposed actions (require human approval; this software never executes them)", ""]
    if not actions:
        L.append("_None._")
    else:
        L += ["| Action | Target | Status | Reviewer | Evidence |", "|---|---|---|---|---|"]
        for a in actions:
            L.append(f"| {a.type} | {_md(a.target)} | {a.status} | {_md(a.reviewer) or '-'} | {', '.join(a.evidence_ids)} |")
    if res.caveats:
        L += ["", "## Caveats", ""] + [f"- {c}" for c in res.caveats]
    if res.validation_notes:
        L += ["", "## Automated validation notes", ""] + [f"- {n}" for n in res.validation_notes]
    L += ["", "## Evidence", ""] + [f"- **{e.id}**: `{e.text.replace('`', "'")}`" for e in evidence]
    return "\n".join(L) + "\n"
