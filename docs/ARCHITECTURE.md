# ZREA Architecture â€” The 4-Tier Zero-Bloat Hybrid

ZREA is designed to solve the core trade-off in AI-assisted reverse engineering:
- **Large 200+ tool MCP servers** burn massive context tokens on tool schemas and suffer setup friction across Windows/macOS/Linux.
- **Skill-only CLI guides** stay small in context but lack persistent session caching, structured pagination, cross-version diffing, and automated clean-room verification.

ZREA unifies both worlds into four progressive tiers.

## Tier 0: Universal Lightweight Skill (`skill/SKILL.md`, <= 6 KB)
Installed into Claude Code, Codex, Cursor, and Gemini CLI via `zrea setup`:
- Enforces **fingerprint-first** recon (`probe` before reading raw artifacts).
- Enforces **strict token budgeting** (`query` with `max_tokens`, default 1500, hard max 4000).
- Requires explicit evidence tags on every claim: `seen`, `inferred`, or `unknown`.
- Provides a complete zero-MCP CLI fallback (`zrea probe`, `zrea query`, `zrea diff`, `zrea verify`).

## Tier 1: 5-Tool Progressive MCP + CLI Router (`@sonnevhq/zrea-mcp`, `zrea`)
Exposes **exactly 5 MCP tools** (`probe`, `query`, `trace`, `diff`, `verify`) with a verified total JSON schema footprint of **<= 3 KB**:
1. `probe` â€” Sub-second magic-byte & stack fingerprinting + content-hashed indexing.
2. `query` â€” Deterministic, cursor-paginated, token-budgeted slicing over indexed artifacts.
3. `trace` â€” Isolated runtime capture (Playwright CDP with temporary `userDataDir` â€” never disrupts the user's Chrome browser) with mandatory local redaction.
4. `diff` â€” Cross-version behavioral diffing across endpoints, feature flags, IPC, SDKs, permissions, security configs, and symbols.
5. `verify` â€” Clean-room spec exporter (`generate_spec`), runnable stateful local mock/RL server generator (`generate_mock`), and differential parity test runner (`diff_test`).

## Tier 2: Shared Local Background Daemon & SQLite Index (`@sonnevhq/zrea-core`)
- Runs strictly on loopback **`127.0.0.1`** with a per-user random local auth token stored in `~/.zrea/daemon.json`.
- Persists sessions, indexed artifacts, and redacted traces in SQLite via Node's built-in `node:sqlite` (`DatabaseSync`) with an automatic JSON-file fallback on older Node versions.
- Content-hashes targets (`SHA-256`) so repeated probes across Claude Code, Codex, Cursor, or Gemini CLI return in milliseconds without re-parsing.
- Every output passes through:
  - **Scope Guard** (`~/.zrea/config.json` optional `allowlist` / `denylist`).
  - **Local Redactor** (scrubs JWTs, Bearer/Basic auth, API keys, cookies, auth headers, emails, and SSN-like patterns into deterministic placeholders like `[REDACTED_JWT_1]`).
  - **Server-Side Token Budgeter** (`clampMaxTokens`, hard cap 4000, deterministic cursor pagination).

## Tier 3: Modular Analyzers & On-Demand Heavy Engines (`@sonnevhq/zrea-analyzers`, `@sonnevhq/zrea-sandbox`)
- **Zero-dependency fast static tier** works immediately out of the box on Windows, macOS, and Linux:
  - Web/Next.js/Vite/Webpack bundles & source maps (`js-deobf`)
  - Electron `.asar` inspection & Main â†” Preload â†” Renderer IPC mapping (`electron`)
  - Chrome Extension MV2/MV3 manifest & permissions (`js-deobf`)
  - Android APK ZIP/manifest/DEX/Hermes/Flutter/JNI triage (`apk`)
  - .NET CLR & Unity `global-metadata.dat` triage (`dotnet-unity`)
  - Native PE/ELF/Mach-O/WASM headers, section Shannon entropy, imports/exports, strings (`native-bridge`)
  - Firmware magic signatures & PCAP/PCAPNG header triage (`firmware-net`)
- **Optional external engine bridges** (`playwright`, `ripgrep`, `jadx`, `apktool`, `ilspycmd`, `Il2CppDumper`, `rizin`, `llvm-objdump`, `ghidra`, `ida`, `hopper`, `binaryninja`, `binwalk`, `tshark`, `mitmproxy`, `frida`) are detected dynamically via `zrea doctor`, invoked lazily via `execFile` (never shell-interpolated) with strict timeouts, and degrade gracefully if missing.

## Open-Source Core & Extensibility Boundary
The entire local CLI, daemon, MCP server, analyzers, sandbox generator, and `SKILL.md` are MIT-licensed with no local paywalls or telemetry lock-in. Clean internal interfaces (`AnalyzerPlugin`, `AnalyzerRegistry`, serializable `DiffOutput` snapshots, `ScopeConfig` hooks) allow external plugins or optional future team/cloud extensions to plug in without altering the local core.
