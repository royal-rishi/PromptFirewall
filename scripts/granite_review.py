"""Optional local-LLM code review helper (Ollama + Granite).

This script is a *developer convenience only*: PromptFirewall's core
detection is deterministic and never depends on a model. The helper
sends explicitly named files to a local Ollama instance for a second
opinion during development. If Ollama is not running, it fails safely
with instructions and changes nothing.

Usage:
    python scripts/granite_review.py app/security/risk_engine.py
    python scripts/granite_review.py --model granite4.2:3b app/main.py

Safety rules:
- Only files you name on the command line are read (no directory scans).
- .env files, databases and key material are refused outright.
- The model output is printed for a human to judge; nothing is applied.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

_REFUSED_SUFFIXES = {".env", ".sqlite3", ".db", ".pem", ".key", ".p12", ".pfx"}
_REFUSED_NAME_PARTS = ("credential", "secret", "token", "password", "id_rsa", ".env")
_MAX_FILE_BYTES = 64 * 1024


def _check_file(path: Path) -> str:
    lowered_name = path.name.lower()
    if (
        lowered_name == ".env"
        or path.suffix.lower() in _REFUSED_SUFFIXES
        or any(part in lowered_name for part in _REFUSED_NAME_PARTS)
    ):
        raise SystemExit(f"Refusing to send sensitive file to a model: {path}")
    if not path.is_file():
        raise SystemExit(f"File not found: {path}")
    content = path.read_bytes()
    if len(content) > _MAX_FILE_BYTES:
        raise SystemExit(f"File too large for review helper ({len(content)} bytes): {path}")
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise SystemExit(f"File is not valid UTF-8 text, refusing to review: {path}") from None
    # Content-level guard (AUD-28): reuse the project's own masker — a
    # file containing key-shaped secrets never reaches the model, even
    # with an innocent filename.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from app.security.sensitive_data import mask_sensitive_data

    _masked, findings = mask_sensitive_data(text)
    secret_kinds = {"api_key", "labeled_secret", "jwt", "url_credentials"}
    if any(finding.kind in secret_kinds for finding in findings):
        raise SystemExit(
            f"Refusing to send file containing secret-shaped content to a model: {path}"
        )
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", help="Files to review (explicit list only)")
    parser.add_argument("--model", default="granite4.2:3b")
    parser.add_argument("--url", default="http://127.0.0.1:11434")
    args = parser.parse_args()

    from urllib.parse import urlparse

    if urlparse(args.url).scheme not in ("http", "https"):
        raise SystemExit(f"Only http/https Ollama URLs are allowed: {args.url}")

    for name in args.files:
        path = Path(name)
        code = _check_file(path)
        prompt = (
            "You are reviewing Python code for a defensive security tool. "
            "List concrete bugs, security issues, and unclear logic. "
            "Do not rewrite the file. Be brief.\n\n"
            f"File: {path.name}\n```python\n{code}\n```"
        )
        payload = json.dumps({
            "model": args.model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2, "num_ctx": 8192},
        }).encode("utf-8")
        # URL scheme validated before the file loop above.
        request = urllib.request.Request(  # noqa: S310
            f"{args.url.rstrip('/')}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=180) as response:  # noqa: S310  # nosec B310
                result = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"Ollama is not reachable at {args.url} ({exc}).", file=sys.stderr)
            print("This helper is optional; PromptFirewall itself needs no LLM.", file=sys.stderr)
            print("Start Ollama locally (ollama serve) and pull the model to use it.", file=sys.stderr)
            return 1
        print(f"\n===== Review: {path} (model: {args.model}) =====")
        print(result.get("response", "(empty response)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
