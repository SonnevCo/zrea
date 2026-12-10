---
name: zrea
description: Zero-bloat reverse engineering and clean-room analysis using ZREA (5-tool MCP + CLI fallback). Use when inspecting web apps, Chrome extensions, Electron ASAR bundles, Android APKs, .NET/Unity assemblies, native PE/ELF/Mach-O/WASM binaries, or diffing app versions.
---

# ZREA — Zero-Bloat Reverse Engineering Discipline

You have access to **ZREA** via either its 5 lean MCP tools (`probe`, `query`, `trace`, `diff`, `verify`) or its zero-MCP CLI fallback (`zrea <cmd> --json`). Follow these non-negotiable rules to preserve context budget and guarantee verifiable accuracy.

## 1. Core Recon Discipline
1. **Fingerprint first, never dump raw files.** Always start with `probe(target)` to classify magic bytes, stack, SDKs, and entry points and populate the content-hashed SQLite cache. Never cat or read minified JS bundles, `.asar` archives, or binaries into context.
2. **Enforce strict token budgets.** Use `query(session_id, kind, selector, max_tokens=1500)` and page with `cursor` only when needed. Hard cap is 4000 tokens. Filter tightly via regex/prefix `selector` (e.g., `auth|login`, `/api/v1/`, `ipc`).
3. **Batch and prioritize static before dynamic.** Extract static `manifest`, `endpoints`, `ipc`, `configs` (feature flags & permissions), and `sdk_usage` first. Only invoke `trace` or heavy native decompilers (`jadx`, `ilspycmd`, `rizin`, Ghidra) when static slicing hits obfuscation or runtime-only behavior.
4. **Tag every finding with explicit evidence status:**
   - `seen`: Directly observed in an indexed artifact, manifest, binary header, or redacted runtime trace.
   - `inferred`: Deduced from surrounding structure, route literals, or behavioral patterns.
   - `unknown`: Missing, obfuscated, packed (high entropy), or not yet verified. Never fabricate behavior—mark it `unknown`.
5. **Respect redaction and scope.** Never disable local secret/PII redaction unless the user explicitly authorizes it for local debugging. Never ask users to kill their primary Chrome browser—`trace(mode="web_cdp")` launches an isolated Playwright profile automatically.

## 2. Standard 5-Tool Workflow

| Step | MCP Tool | Purpose |
| :--- | :--- | :--- |
| 1 | `probe(target, goal?, clean_room?)` | Sub-second stack & magic-byte X-ray; returns `session_id` and `recommended_queries`. |
| 2 | `query(session_id, kind, selector, cursor?, max_tokens?, clean_room?)` | Token-budgeted paging over `manifest`, `endpoints`, `ipc`, `configs`, `sdk_usage`, `symbols`, `strings`, `ast`, `decompile`, `call_graph`. |
| 3 | `trace(session_id, mode, url_or_launch?, filter?, duration_sec?, redact=true)` | Capture live HTTP/WS/IPC events (`web_cdp`, `electron_ipc`, `http_proxy`, `frida`) with mandatory local redaction. |
| 4 | `diff(target_a, target_b, focus?, max_tokens?)` | Cross-version behavioral changelog (endpoints, feature flags, IPC, SDKs, permissions, security, symbols). |
| 5 | `verify(session_id, mode, rebuild_cmd?, output_dir?)` | `generate_spec` (clean-room OpenAPI/Zod/state machine), `generate_mock` (local 127.0.0.1 stateful server), or `diff_test` (parity check against rebuild). |

## 3. Two-Stage Clean-Room Rebuild Protocol
When rebuilding a feature or interoperability layer cleanly:
1. **Stage A (Analyst):** Call `probe(target, clean_room=true)` and `verify(session_id, mode="generate_spec")`. Inspect only `spec.md`, `openapi.json`, `schemas.ts`, `state-machine.json`, and `io-vectors.json` (zero verbatim source code).
2. **Stage B (Builder):** Implement the clean-room target from the abstract spec alone, then verify parity via `verify(session_id, mode="diff_test", rebuild_cmd="http://127.0.0.1:<port>")`.

## 4. Zero-MCP CLI Fallback
If MCP is unavailable, run the identical commands directly via shell:
```bash
zrea probe ./target --json
zrea query <session_id> endpoints ".*" --max-tokens 1500 --json
zrea trace <session_id> web_cdp --url http://127.0.0.1:3000 --duration 5 --json
zrea diff ./v1 ./v2 --focus endpoints,feature_flags,ipc --json
zrea verify <session_id> generate_spec --output-dir ./clean-spec --json
zrea verify <session_id> diff_test --rebuild-cmd "http://127.0.0.1:4000" --json
zrea doctor
```
