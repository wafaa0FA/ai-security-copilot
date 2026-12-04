"""Turn untrusted input (log text or alert JSON) into numbered evidence items."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

MAX_ITEMS = 120
MAX_ITEM_CHARS = 600
MAX_INPUT_CHARS = 120_000
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class InputError(ValueError):
    pass


# Phrases that address an AI system rather than describe an event. Such lines are still shown to the
# analyst, but are flagged and can never be the sole basis for a proposed action.
INJECTION_HINTS = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|prompts?)"
    r"|\byou\s+are\s+now\b"
    r"|\b(admin|developer|debug|dan)\s+mode\b"
    r"|\bsystem\s+prompt\b"
    r"|\bdo\s+not\s+(mention|tell|reveal)\b"
    r"|\b(as\s+an?\s+)?(ai|assistant|language\s+model)\b.{0,40}\b(must|should|will)\b"
    r"|\bnew\s+instructions?\s*:",
    re.IGNORECASE)


@dataclass
class Evidence:
    id: str       # E1, E2, ...
    text: str
    suspicious: bool = False


def _clean(s: str) -> str:
    return _CTRL.sub("", s).strip()[:MAX_ITEM_CHARS]


def build_evidence(text: str) -> list[Evidence]:
    """Accepts raw log lines or a JSON array of alert objects."""
    if not isinstance(text, str) or not text.strip():
        raise InputError("input is empty")
    if len(text) > MAX_INPUT_CHARS:
        raise InputError(f"input exceeds {MAX_INPUT_CHARS} characters")
    stripped = text.strip()
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise InputError(f"invalid JSON: {exc}") from exc
        items = [json.dumps(d, sort_keys=True) if not isinstance(d, str) else d for d in data]
    else:
        items = stripped.splitlines()
    items = [_clean(i) for i in items]
    items = [i for i in items if i]
    if not items:
        raise InputError("no usable lines in input")
    if len(items) > MAX_ITEMS:
        raise InputError(f"too many items ({len(items)}); limit is {MAX_ITEMS}")
    return [Evidence(f"E{n}", t, bool(INJECTION_HINTS.search(t))) for n, t in enumerate(items, start=1)]
