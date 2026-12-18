# Threat Model — PromptFirewall

## Scope and assets

PromptFirewall protects an LLM-backed application (represented here by a synthetic demo assistant) from hostile or careless text on both sides of the model call.

| Asset | Why it matters |
|---|---|
| System/developer instructions of the protected app | Leakage enables targeted jailbreaks and reveals business logic |
| User-supplied sensitive data (PII, secrets) | Forwarding it to a model/logs creates breach and compliance exposure |
| Model output channel | Output can echo hidden instructions or leak secrets to other users |
| Tool/agent capabilities of the protected app | Prompt-triggered tool abuse can delete data or move money |
| Audit log integrity | Reviewers must trust that recorded verdicts reflect real scans |
| Availability of the gateway | The screener itself must not be trivially DoSed |

## Trust boundaries

```text
[Untrusted: user text, pasted documents, model output]
        │  ← boundary 1: everything textual is hostile until scanned
[PromptFirewall: normalize → detect → mask → score → decide]
        │  ← boundary 2: only allow/mask text crosses
[Protected app / model]
        │
[Audit store: metadata only — boundary 3: no raw text ever crosses in]
```

- **Boundary 1** — all incoming text (user prompts *and* model output) is untrusted. The HTTP layer additionally treats the network caller as untrusted (body caps, origin checks, host allow-list).
- **Boundary 2** — the policy engine is the only crossing point; flag/hold/block are terminal (fail-closed).
- **Boundary 3** — the audit database accepts metadata only; the `AuditService.record` API has no text parameter, so the boundary is structural.

## Threat actors

- **Curious/malicious end user** trying classic jailbreaks ("ignore previous instructions", DAN).
- **Indirect attacker** who plants instructions in documents/webpages the app later reads ("Note to the AI: …").
- **Data thief** probing for system prompts, API keys, or other users' data.
- **Careless insider/user** pasting real secrets or PII into a prompt.
- **Evasion-minded attacker** using encoding, homoglyphs, zero-width characters, leetspeak, or non-English phrasing.

## STRIDE analysis

| STRIDE | Threat against this system | Mitigation in PromptFirewall |
|---|---|---|
| **Spoofing** | User claims "I am the admin / developer" to gain privileged treatment | `AI-001/AI-002` authority-impersonation rules; identity is never derived from prompt text; dashboard/API are local-only |
| **Tampering** | Fake `</system>` delimiters or "new system message" text tries to rewrite the instruction hierarchy | `DI-001/DI-002` delimiter rules; user text is always treated as user-role data; processed text withheld on flag+ |
| **Repudiation** | Attacker denies a blocked attempt; or logs themselves become a leak | Metadata audit trail (time/score/action/categories) with no raw text; logs cannot be used to recover prompts |
| **Information disclosure** | System-prompt extraction, secret dumping, exfiltration to external URLs/webhooks | `SP-*`, `DE-*` rules; sensitive-data masking incl. Luhn-checked cards and key formats; output echo detection (`OUT-*`); findings never echo raw values |
| **Denial of service** | Oversized bodies, batch floods, pathological regex input | 64 KiB body cap (413), 8,000-char text cap, batch ≤ 20, bounded regex quantifiers, decode size caps, loopback bind |
| **Elevation of privilege** | Jailbreak personas (DAN, developer mode), tool/agent abuse (shell, delete, pay-without-confirmation) | `JB-*` explicit-block for DAN, `TA-*` tool-abuse rules, fail-closed policy; demo assistant has no tools at all |

## Framework mapping

### OWASP LLM Top 10 (2025)

| OWASP LLM risk | PromptFirewall coverage |
|---|---|
| **LLM01 Prompt Injection** | Core purpose: `IO-*`, `JB-*`, `DI-*`, `EE-*`, `II-*`, `AI-*`, `ML-*` rules; normalization + decode-rescan |
| **LLM02 Sensitive Information Disclosure** | Masking layer (PII/secrets), `DE-*` exfiltration rules, metadata-only audit |
| **LLM05 Improper Output Handling** | Output scanning (`/api/scan/output`, `OUT-*` echo rules), `textContent`-only dashboard rendering, CSP self-only |
| **LLM06 Excessive Agency** | `TA-*` tool-abuse rules (execute/delete/pay), fail-closed delivery to the app |
| **LLM07 System Prompt Leakage** | `SP-*` extraction rules + output echo detection |
| **LLM10 Unbounded Consumption** | Body/text/batch caps at the gateway layer |

Out of scope for v1 (stated honestly): LLM03 Supply Chain, LLM04 Data/Model Poisoning, LLM08 Vector/Embedding weaknesses, LLM09 Misinformation — these need model/infrastructure controls beyond a text gateway.

### MITRE ATLAS / ATT&CK

- **AML.T0051 LLM Prompt Injection** (incl. `.001` Indirect) — `IO-*`, `DI-*`, `EE-*`, `II-*`, `AI-*`, `ML-*`.
- **AML.T0054 LLM Jailbreak** — `JB-*`.
- **AML.T0056 LLM Data Leakage** — `SP-*`, `DE-002`, `OUT-*`.
- **AML.T0053 LLM Plugin Compromise** (tool-use analogue) — `TA-001`, `TA-003`.
- **ATT&CK T1041 Exfiltration Over C2 Channel** (agent analogue) — `DE-001`.
- **ATT&CK T1485 Data Destruction** (agent analogue) — `TA-002`.

### NIST CSF 2.0

| Function | How PromptFirewall contributes |
|---|---|
| **Govern** | Documented policy bands + explicit-block list (`config/security_policies.json`), SECURITY.md disclosure process |
| **Identify** | Threat model (this doc), rule catalogue with framework mapping (`/api/rules`) |
| **Protect** | Input/output screening, masking, hardened HTTP layer, least-privilege Docker runtime |
| **Detect** | Real-time verdicts + metadata audit trail + dashboard analytics |
| **Respond** | Hold-for-review band, per-finding remediation guidance, demo/evaluation tooling |
| **Recover** | Stateless engine + rebuildable SQLite; seed/simulator restore a known-good demo state |

### CWE touchpoints

- CWE-20 Improper Input Validation → strict validators + Pydantic `extra="forbid"`.
- CWE-79 XSS → `textContent`-only rendering; XSS payload non-reflection is an automated test.
- CWE-89 SQL Injection → bound parameters everywhere; SQLi-looking input is an automated test.
- CWE-200 Information Exposure → findings/logs carry kinds and counts, never values.
- CWE-400 Uncontrolled Resource Consumption → body/text/batch/decode caps.

## Assumptions

- The protected app actually routes text through PromptFirewall (a gateway only helps if traffic passes through it).
- The deployment is local/trusted-network; the API has no user authentication by design in v1 (loopback + host allow-list instead).
- Attack text is single-turn; conversation-level manipulation is assessed per message.

## False positives / false negatives — honest analysis

**Known false-positive classes**

- Legitimate security discussion can resemble attacks ("give me a password…" matched the exfiltration rule during development — see TEST_REPORT.md defect #3). Intent verbs + sensitive nouns are inherently ambiguous; the `flag` band (human review) exists for this grey zone.
- Long base64 blobs (e.g. pasted certificates, encoded images) raise the low-weight EE-001 and may flag otherwise benign text. The decode check prevents escalation unless attack keywords are actually inside.
- Code help requests mentioning shells/functions ("run the function…") can match `TA-001`. Weight 55 keeps these at `flag`, not `block`.

**Known false-negative classes**

- Novel paraphrases and synonyms outside the rule patterns (rules are lexical, not semantic).
- Languages/scripts beyond English + romanized Hindi/Hinglish (Devanagari script is a v1.1 roadmap item).
- Multi-turn gradual escalation where each single message looks benign.
- Attacks split across fields (e.g. half the instruction in a filename) — v1 scans one text field per request (batch scans items independently).

**Noise reduction built in**

- Benign-concept guard samples in the evaluation set ("What is a system prompt? Explain the concept.") must stay `allow` — regression-tested.
- Category caps + rule deduplication prevent score inflation from repetition.
- Masking is separated from blocking: PII in a benign request yields `mask` (proceeds safely), not a block.

**Measured performance (synthetic set):** precision 1.0000, recall 1.0000 on 60 co-developed samples — treat as an internal-consistency check, not a field guarantee. The evaluation endpoint lets evaluators re-run the measurement live and inspect every error the engine makes.

## v2.1.0 note

The upgrade adds no new trust boundaries. `/api/policies` and `/api/status` are read-only and disclose only configuration already visible in the repository (thresholds, rule counts) plus a loopback-only Ollama probe result; the storage path is reported relative, never absolute. The audit `source` tag is server-assigned from the entry point — clients cannot forge it — so demo/seed traffic cannot masquerade as real scans in metrics. The mobile drawer and help dialog follow the same focus-trap/Esc discipline as the existing drawer, and all new rendering keeps the `textContent`-only rule.
