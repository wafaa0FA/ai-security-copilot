"""LLM access. Only a local Ollama runtime is supported (no data leaves the machine)."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Protocol

DEFAULT_MODEL = "qwen2.5:7b-instruct"


class LLMError(RuntimeError):
    """The model runtime is unreachable or returned an unusable response."""


class LLMClient(Protocol):
    model: str

    def chat_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]: ...
    def health(self) -> dict[str, Any]: ...


class OllamaClient:
    def __init__(self, base_url: str | None = None, model: str | None = None, timeout: int = 180) -> None:
        self.base_url = (base_url or os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")).rstrip("/")
        host = urllib.parse.urlparse(self.base_url).hostname or ""
        if host not in {"127.0.0.1", "localhost", "::1"} and os.environ.get("COPILOT_ALLOW_REMOTE_LLM") != "1":
            raise LLMError("Refusing non-local LLM endpoint (set COPILOT_ALLOW_REMOTE_LLM=1 to override)")
        self.model = model or os.environ.get("COPILOT_MODEL", DEFAULT_MODEL)
        self.timeout = timeout

    def _call(self, path: str, body: dict | None = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data,
                                     headers={"Content-Type": "application/json"},
                                     method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read())
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise LLMError(f"Ollama request to {path} failed: {exc}") from exc

    def health(self) -> dict[str, Any]:
        try:
            tags = self._call("/api/tags")
        except LLMError as exc:
            return {"available": False, "detail": str(exc), "model": self.model}
        names = [m["name"] for m in tags.get("models", [])]
        return {"available": self.model in names, "model": self.model, "installed_models": names,
                "detail": "" if self.model in names else f"model {self.model} not installed"}

    def chat_json(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        out = self._call("/api/chat", {
            "model": self.model, "stream": False, "format": schema,
            "options": {"temperature": 0, "seed": 7, "num_ctx": 8192},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        content = out.get("message", {}).get("content", "")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise LLMError(f"model did not return valid JSON: {content[:120]!r}") from exc
        if not isinstance(parsed, dict):
            raise LLMError("model returned JSON that is not an object")
        return parsed
