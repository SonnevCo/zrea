# Clean-Room Engineering & Interoperability Guide

ZREA is built for **legitimate interoperability research, security auditing of authorized targets, dependency verification, and clean-room reimplementation**.

## Two-Stage Clean-Room Workflow (`--clean-room`)

Traditional reverse-engineering workflows risk contaminating a new codebase by pasting proprietary or decompiled code directly into the implementing developer's (or coding agent's) context window.

ZREA enforces a strict two-stage clean-room boundary:

### Stage 1 — Analyst (Specification Extraction)
Run ZREA with `--clean-room` (`clean_room: true`):
```bash
zrea probe ./target-app --clean-room --json
zrea verify <session_id> generate_spec --output-dir ./clean-spec --json
```

When `--clean-room` is enabled:
- `query` automatically strips verbatim source code, decompiled snippets, and pseudocode (`content` is omitted and sensitive metadata keys are dropped).
- `verify(mode="generate_spec")` exports only abstract behavioral artifacts:
  - `spec.md` — High-level functional specification (verified free of raw source blocks).
  - `openapi.json` — Inferred OpenAPI 3.1 contract.
  - `schemas.ts` — Zod TypeScript validation schemas.
  - `state-machine.json` — Abstract state transition graph.
  - `io-vectors.json` — Input/output behavioral test vectors.
- ZREA runs an automated compliance validator (`verifyCleanRoomCompliance`) and sets `clean_room_verified: true` only when zero forbidden verbatim source patterns appear in `spec.md`.

### Stage 2 — Builder (Independent Implementation + Differential Parity)
A separate developer or isolated agent reads **only** the `./clean-spec` directory—never the original artifact—and builds an independent implementation.

Once built, verify behavioral parity automatically:
```bash
zrea verify <session_id> diff_test --rebuild-cmd "http://127.0.0.1:4000" --json
```
Or let ZREA spawn your local rebuild server on an ephemeral loopback port:
```bash
zrea verify <session_id> diff_test --rebuild-cmd "node ./my-clean-rebuild/server.mjs" --json
```

ZREA executes every recorded I/O vector, checks HTTP status codes and recursive JSON response schemas, and reports exact per-vector pass/fail parity.

## Mandatory Local Redaction & Scope Controls
- **Redaction is ON by default** across `probe`, `query`, and `trace`. JWTs, Bearer/Basic tokens, API keys (`sk_`, `ghp_`, `AIza`, AWS `AKIA`, etc.), session cookies, `Authorization` headers, PEM private keys, and emails are replaced locally with deterministic placeholders (`[REDACTED_JWT_1]`) before leaving your machine.
- **Optional Scope Policy** (`~/.zrea/config.json`): Restrict ZREA to approved workspace directories or block remote URLs:
```json
{
  "allowlist": ["C:/Users/you/authorized-targets"],
  "denylist": ["C:/Windows", "/etc"],
  "allowRemoteUrls": true,
  "defaultRedact": true,
  "defaultMaxTokens": 1500
}
```

## Legal, Privacy & Terms (SONNEV)
- **Terms of Service:** https://contact.sonnev.com/legal/terms#zrea
- **Privacy Policy:** https://contact.sonnev.com/legal/privacy#zrea
- **Security Disclosure:** https://contact.sonnev.com/security
- **Maintainer:** `some1-ops` · **Company:** SONNEV (`@sonnevhq`, `github.com/sonnevco`)

