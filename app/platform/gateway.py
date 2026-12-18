"""Mode B managed gateway (experimental, feature-flagged).

Workflow: authenticate app (API key) -> scan input messages -> policy
-> forward approved request to the configured provider -> scan output
-> policy -> return permitted response. Fail-closed throughout: any
scanner or provider failure returns an error, never an unscanned
response. Non-streaming only, so the full output is scanned before
delivery.

The only bundled adapter is local Ollama. The provider host is
allowlisted from configuration (PF_OLLAMA_URL host); user input can
never influence the destination URL (SSRF-safe). Provider credentials
are env-managed and never stored or exposed to the frontend.
"""

from __future__ import annotations

from urllib.parse import urlparse

import httpx

from app.platform import services


class GatewayError(services.PlatformError):
    pass


def _host_allowed(base_url: str) -> bool:
    host = (urlparse(base_url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


async def ollama_chat(*, base_url: str, model: str, messages: list[dict],
                      timeout_seconds: float) -> str:
    """Call local Ollama /api/chat; raise GatewayError on any failure."""
    if not _host_allowed(base_url):
        raise GatewayError(503, "Gateway provider host is not allowlisted.")
    url = f"{base_url.rstrip('/')}/api/chat"
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": False,
        "options": {"temperature": 0.4},
    }
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            response = await client.post(url, json=payload)
    except httpx.HTTPError:
        raise GatewayError(503, "AI provider is unavailable. Request was not forwarded.") from None
    if response.status_code != 200:
        raise GatewayError(503, "AI provider returned an error. No response was delivered.")
    try:
        data = response.json()
        content = data["message"]["content"]
    except (ValueError, KeyError, TypeError):
        raise GatewayError(503, "AI provider returned an unreadable response.") from None
    if not isinstance(content, str) or not content.strip():
        raise GatewayError(503, "AI provider returned an empty response.")
    return content[:20000]
