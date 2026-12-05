# VAPT Evidence Workbench — Security Audit Report

## Assessment Metadata

- **Assessment ID:** `vapt-demo-20261205`
- **Target URL:** `http://127.0.0.1:3000/login`
- **Generated At (UTC):** `2026-12-05T12:15:01+00:00`
- **Total Findings:** 4

## Severity Summary

| Severity | Count |
| --- | ---: |
| CRITICAL | 0 |
| HIGH | 1 |
| MEDIUM | 2 |
| LOW | 1 |
| INFO | 0 |

## Cryptographic Limitations of Local SHA-256 Hashing

> **Notice:** Local `SHA-256` hashing in `manifest.json` detects accidental file corruption and uncoordinated post-collection edits to evidence files, but it does **not** provide cryptographic non-repudiation or tamper-proof chain-of-custody. Any actor with write access to the local filesystem can modify an evidence artifact and recompute its `SHA-256` digest in `manifest.json`.
