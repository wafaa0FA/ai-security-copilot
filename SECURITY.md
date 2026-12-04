# Security Policy

Defensive, educational project. Report vulnerabilities through a private security advisory once the repository is published.

- The server binds to `127.0.0.1` and has **no authentication**; do not expose it to untrusted networks.
- The LLM endpoint must be loopback unless `COPILOT_ALLOW_REMOTE_LLM=1` is set deliberately.
- Analyse only synthetic or authorised data. Logs may contain sensitive information; nothing is sent to external services.
- Model output is untrusted and is validated before display; no action is ever executed by this software.
