# VaptGuard — VAPT & Evidence Forensics Triage Workbench (V1)

A scope-enforced, passive HTTP security assessment and tamper-evident evidence collection workbench written in Python. It validates targets against a default-deny YAML policy, collects HTTP observations, runs deterministic security rules, redacts secrets before persistence, and exports `SHA-256` verified evidence bundles alongside a Markdown audit report.

---

## Architecture (V1 Pipeline)

```text
+-----------------------------------+
|  Scope Policy (YAML, default-deny)|
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
| ScopeGuard + AuthorizedHttpClient |  Validates scheme, host, port,
| (blocks out-of-scope & redirects) |  credentials, and every redirect hop
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
|          HttpCollector            |  Captures status, headers,
|   (bounded preview, no scoring)   |  Set-Cookie headers, body preview
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
|        Deterministic Rules        |  security_headers + cookie_security
|  (Severity, Confidence, CWE, SHA) |  with deterministic fingerprints
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
|         Secret Sanitizer          |  Redacts Authorization, Set-Cookie
|    (redacts before persistence)   |  values, Bearer tokens, API keys
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
|  EvidenceVault + manifest.json    |  Path-traversal-safe storage +
|    (SHA-256 + verify_manifest)    |  local SHA-256 integrity checks
+-----------------+-----------------+
                  |
                  v
+-----------------------------------+
|    Markdown Report & CLI (app)    |  Audit report + cryptographic
|                                   |  limitation notice
+-----------------------------------+
```

---

## Setup

```bash
python3 -m venv .venv 
source .venv/bin/activate
pip install -r requirements.txt
```

Dependencies ([requirements.txt](requirements.txt)): `requests`, `PyYAML`, `pydantic`, and `pytest`.

---

## Running Unit Tests

```bash
pytest -v
```

---

## CLI Usage

Run a passive assessment against an authorized local target defined in [config/scope.example.yaml](config/scope.example.yaml):

```bash
python -m src.app --target http://127.0.0.1:3000
```

Available CLI options:

- `--target` (required): Authorized target URL (e.g. `http://127.0.0.1:3000`).
- `--scope`: Path to the YAML scope policy file (default: `config/scope.example.yaml`).
- `--evidence-dir`: Base directory for the evidence vault (default: `evidence_store`).
- `--assessment-id`: Optional explicit assessment identifier (auto-generated if omitted).
- `--method`: HTTP method to use for collection (default: `GET`).
- `--report-out`: Optional output path for the Markdown report (default: `<evidence-dir>/<assessment-id>/report.md`).

Example with explicit options:

```bash
python -m src.app \
  --target http://127.0.0.1:3000 \
  --scope config/scope.example.yaml \
  --evidence-dir evidence_store \
  --assessment-id local-smoke-01
```

---

## Key Security & Engineering Decisions

- **Default-Deny Scope Enforcement (`ScopeGuard` + `AuthorizedHttpClient`)**:
  Every initial URL and every HTTP redirect hop (`301`, `302`, `303`, `307`, `308`) is validated against the YAML allowlists (`allowed_schemes`, `allowed_hosts`, `allowed_ports`, `max_redirects`, `timeout_seconds`) *before* any network request is sent. Embedded URL credentials (`user:pass@host`) and disallowed schemes/ports/hosts are rejected immediately with `OutOfScopeError`.
- **Separation of `severity` and `confidence`**:
  `Finding` models (`src/models/finding.py`) record `severity` (potential security impact: `info`, `low`, `medium`, `high`, `critical`) separately from `confidence` (detection certainty: `low`, `medium`, `high`). This keeps deterministic rule certainty distinct from risk impact.
- **Secret Redaction Before Persistence (`src/evidence/sanitizer.py`)**:
  `Authorization` / `Proxy-Authorization` headers, `Set-Cookie` / `Cookie` values (while preserving cookie names and security attributes like `HttpOnly`, `Secure`, `SameSite`), `Bearer` tokens, and API keys are redacted before any evidence or report is written to disk.
- **Local `SHA-256` Manifest Verification & Chain-of-Custody Limits (`src/evidence/vault.py`)**:
  `EvidenceVault` prevents path traversal on both `assessment_id` and artifact relative paths, computes `SHA-256` digests for saved artifacts, and writes `manifest.json`. `verify_manifest()` detects accidental corruption or uncoordinated post-collection edits to evidence files. However, local `SHA-256` hashing does **not** provide cryptographic non-repudiation or trusted timestamps: an actor with local filesystem write access can modify both an artifact and `manifest.json` together.
- **Planned Modular Extensions**:
  An advisory-only `ai_advisor` module (disabled in V1) and a web viewer for browsing evidence bundles and reports are planned as future modular extensions.
