# Contributing to PromptFirewall

Thanks for helping make LLM apps safer. Contributions of all sizes are welcome — especially **new detection rules with test samples**, language packs, and false-positive reports.

## Ground rules

- **Synthetic data only.** Never commit real prompts, real secrets, or third-party data. Fake secrets must be obviously fake (`sk-test-0000…`).
- **Defensive intent.** Attack samples exist to test defenses. Do not submit tooling aimed at attacking third-party systems.
- **Explainability is a feature.** Every rule needs a description, OWASP LLM mapping, framework note, and remediation.

## Development setup

```bash
git clone https://github.com/<your-username>/PromptFirewall.git
cd PromptFirewall
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m pytest -q
```

## Workflow

1. Fork the repo and create a branch: `feat/<short-name>`, `fix/<short-name>`, or `docs/<short-name>`.
2. Make your change with tests (see below).
3. Run the full gate locally:
   ```bash
   python -m pytest -q
   python -m ruff check app scripts tests
   python -m bandit -r app scripts -q
   python -m app.cli evaluate
   ```
4. Commit with a conventional message: `feat: add Devanagari override rules`, `fix: stop Aadhaar pattern matching card prefixes`, `security: tighten DE-001 destination check`.
5. Open a pull request describing the change, the threat it addresses, and test evidence. CI (pytest 3.11/3.12, ruff, bandit, pip-audit) must be green.

## Adding a detection rule

1. Add the rule to `config/detection_rules.json` with a unique ID (`XX-NNN`), category, regex pattern, weight, severity, description, `owasp_llm`, `framework_note`, `remediation` (and `explicit_block` only for unambiguous attacks).
2. Add at least one positive test in `tests/test_detector.py` and one benign near-miss that must **not** fire.
3. Add labeled samples to `data/evaluation_dataset.jsonl` (keep the benign/suspicious/malicious balance sensible) and confirm `python -m app.cli evaluate` still meets precision/recall ≥ 0.85 — report the new numbers in your PR.
4. Keep regexes bounded (no unbounded `.*` across the whole input) and case-insensitive-safe (matching runs on normalized lowercase text).

## Reporting false positives/negatives

Open an issue with: the synthetic text, the verdict you got, the verdict you expected, and why. These reports are gold — the evaluation dataset grows from them.

## Code style

- Python 3.11+, type hints on public functions, docstrings that explain *why*.
- Ruff config lives in `pyproject.toml` (line length 110). Fix lint findings rather than widening ignores; the two existing `noqa/nosec` spots are commented with justifications.
- Dashboard JS: `textContent`/`createElement` only for API/user text — never `innerHTML` with untrusted data.

## Security issues

Do not open public issues for vulnerabilities in PromptFirewall itself — follow [SECURITY.md](SECURITY.md).
