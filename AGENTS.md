# ZREA — Agent Instructions (`SonnevCo/zrea`, MIT Open Source)

Read this file before modifying `sonnev-zrea`. All coding agents (Codex, Claude Code, Cursor, Copilot, Gemini) must follow these rules.

## 1. Repository Identity & Boundaries
- **Product:** ZREA (*Zero-Bloat Reverse Engineer Anything*) — unified 5-tool MCP server (`probe`, `query`, `trace`, `diff`, `verify`), CLI (`@sonnevhq/zrea`), universal agent skill (`skill/SKILL.md`), shared `127.0.0.1` `node:sqlite` daemon, and clean-room differential parity verifier.
- **Visibility:** **PUBLIC (MIT License)** at `https://github.com/SonnevCo/zrea`.
- **Hard Privacy/Isolation Boundary:** NEVER commit private marketing website code (`sonnev-zrea-web`), internal operations docs (`sonnev-operations`), private roadmaps, credentials, or `.env*` files into this public repository.
- **Brand & Copy:** Built by **SONNEV** (`https://sonnev.com`), maintained by `some1-ops`. Use global US-default terminology. Never invent benchmarks, customers, or unverified claims.

## 2. Hard Engineering Invariants (Do Not Weaken)
1. **Strict Protocol Budgets:**
   - Exactly **5 MCP tools** (`probe`, `query`, `trace`, `diff`, `verify`) in `packages/mcp/src/index.ts`.
   - Combined `JSON.stringify(ZREA_MCP_TOOLS)` byte length MUST stay **strictly `<= 3,072` bytes (`<= 3 KB`)** with 100% parameter `description` coverage and MCP `annotations` (`packages/mcp/src/mcp.test.ts` enforces this).
   - `skill/SKILL.md` MUST stay **strictly `<= 6,144` bytes (`<= 6 KB`)**.
2. **Security & Local-First Hygiene:**
   - Mandatory local secret/PII redaction (`packages/core`) stays ON by default before MCP stdout or CLI output.
   - Local daemon and mock servers bind strictly to `127.0.0.1`.
   - Use `execFile` / argument arrays (never shell-interpolated command strings).
   - `trace(mode="web_cdp")` launches an isolated Playwright `userDataDir` and never kills the user's primary Chrome.
   - `--clean-room` mode strips verbatim source/decompiled code and emits abstract behavioral contracts only (`clean_room_verified: true`).
3. **Cross-Platform First-Class Support:** Must work cleanly on Windows (`win32/x64`), macOS, and Linux using Node built-in `node:sqlite` (zero `node-gyp` required). Optional heavy engines (`jadx`, `ilspycmd`, `rizin`, Ghidra, Frida) degrade gracefully with `zrea doctor` install hints.

## 3. Documentation-Impact Checklist (Mandatory on Meaningful Changes)
Before finishing any meaningful change, assess and update all affected files:
- **Code / Tool Schema / CLI changes:** Update `README.md`, `packages/cli/README.md` (via `node scripts/publish-dual.mjs sync`, preserving absolute raw GitHub SVG URLs), `docs/ARCHITECTURE.md`, `docs/FAQ.md`, `skill/SKILL.md`, `lhm.plugin.json`, `server.json`, and `CHANGELOG.md`.
- **Feature / Milestone completions:** Update `ROADMAP.md` using explicit status labels (`SHIPPED`, `IMPLEMENTED, UNVERIFIED`, `IN PROGRESS`, `PLANNED`, `BLOCKED`, `DEPRECATED`).
- **Benchmarks:** Never edit benchmark tables by hand — run `pnpm bench` and report live-measured outputs with environment caveats.
- **Cross-Repository Impact:** When shipping a new npm version or capability change, record required follow-ups in sibling repos: `sonnev-zrea-web` (`zrea.sonnev.com`), `contact-sonnev` (`registry/registry.json` + `public/registry.json` + `docs/zrea/`), `sonnev-web` (`src/content/products.ts` + `/zrea`), `sonnev-nodal`, and `sonnev-operations`.
- **Internal-only refactors:** If a change has zero external behavior, CLI, schema, or setup impact, skip unrelated marketing/doc churn.

## 4. Verification Gate Before Commit/Push
Run and observe passing before committing:
```bash
pnpm build
pnpm typecheck
pnpm test
pnpm bench
node packages/cli/dist/index.js doctor
```
Review `git diff` to ensure zero secrets, zero untracked temp artifacts, and zero unrelated edits.

## 5. Safe Git & Publishing Behavior
- Preserve unrelated uncommitted changes; never force-push or rewrite shared history.
- Distinguish Git pushes from package releases (`@sonnevhq/zrea*` on npm, `@sonnevco/zrea*` on GitHub Packages, `io.github.SonnevCo/zrea` on Official MCP Registry via GitHub OIDC, and `sonnevco-zrea` on LobeHub via `lhm plugin update`).
- Never print, log, or commit auth tokens.
