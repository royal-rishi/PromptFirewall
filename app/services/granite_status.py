"""Live Granite/Ollama availability probe (v2.1.0, FR11/FR12).

The Settings screen must only claim Granite is available when the local
Ollama service actually answers. This probe queries ``/api/tags`` with a
short timeout and reports exactly what it found:

- reachable + configured model listed -> available, with the model tag
- reachable + model missing          -> available (Ollama up), model None
- unreachable / bad response         -> available False, reason
  "not reachable" (never a fabricated success)

Core detection never depends on this; the probe is read-only and sends
no user data anywhere.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

PROBE_TIMEOUT_SECONDS = 1.5


def _fetch_tags(ollama_url: str, timeout: float) -> list[str]:
    """Return installed model names from Ollama ``/api/tags``.

    Split out so tests can monkeypatch the network boundary.
    """
    # Only http(s) Ollama endpoints are ever probed (config validates
    # the same at startup); file:/custom schemes are refused here too.
    if not ollama_url.startswith(("http://", "https://")):
        raise ValueError("Ollama URL must start with http:// or https://.")
    request = urllib.request.Request(  # noqa: S310
        f"{ollama_url.rstrip('/')}/api/tags",
        headers={"Accept": "application/json"},
    )
    # Scheme is restricted to http(s) above and the URL is operator
    # configuration (loopback by default), never user input.
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310  # nosec B310
        payload = json.loads(response.read().decode("utf-8"))
    models = payload.get("models", []) if isinstance(payload, dict) else []
    names: list[str] = []
    for model in models:
        if isinstance(model, dict):
            name = model.get("name") or model.get("model")
            if isinstance(name, str) and name:
                names.append(name)
    return names


def check_granite(
    ollama_url: str,
    granite_model: str,
    *,
    timeout: float = PROBE_TIMEOUT_SECONDS,
) -> dict:
    """Probe local Ollama for the configured Granite model."""
    try:
        installed = _fetch_tags(ollama_url, timeout)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return {
            "available": False,
            "model": None,
            "configured_model": granite_model,
            "installed_models": [],
            "reason": "not reachable",
        }
    matched = next((name for name in installed if name == granite_model), None)
    if matched is None:
        # Accept a family match (e.g. configured "granite4.2:3b" listed
        # under a longer tag) only when the listed name is explicit.
        matched = next(
            (name for name in installed if name.startswith(granite_model.split(":")[0])),
            None,
        )
    return {
        "available": True,
        "model": matched,
        "configured_model": granite_model,
        "installed_models": installed,
        "reason": (
            "model listed by local Ollama"
            if matched
            else "Ollama reachable; configured model not listed"
        ),
    }
