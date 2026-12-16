# Changelog

All notable changes to **ZREA** (`@sonnevhq/zrea`, `@sonnevhq/zrea-mcp`, `@sonnevhq/zrea-core`, `@sonnevhq/zrea-analyzers`, `@sonnevhq/zrea-sandbox`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.3] - 2026-12-14

### Added
- 100% JSON Schema parameter `description` coverage across all 19 parameters of the 5 MCP tools (`probe`, `query`, `trace`, `diff`, `verify`) while remaining strictly under the 3 KB budget (`3,066 B` / `<= 3,072 B`).
- MCP tool `annotations` (`readOnlyHint`, `idempotentHint`, `openWorldHint`, `destructiveHint`) on all 5 tools in `@sonnevhq/zrea-mcp@0.1.2`.
- Automated unit-test enforcement in `packages/mcp/src/mcp.test.ts` verifying `<= 3,072 B`, 100% parameter descriptions, and MCP annotations.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running clean `build`, `typecheck`, `test`, and `bench`, plus `.github/dependabot.yml`.
- Canonical `AGENTS.md`, `CLAUDE.md`, `ROADMAP.md`, `CHANGELOG.md`, and `.github/PULL_REQUEST_TEMPLATE.md`.

### Changed
- Tightened tool descriptions for sibling disambiguation, return-value clarity, and side-effect transparency (raising Glama TDQS from `C 2.8/5` to `A 4.0/5` across 5/5 tools and Glama Discovery Score to `100%`).
- Updated `scripts/publish-dual.mjs` to automatically rewrite relative `docs/assets/` paths to absolute raw GitHub URLs when syncing `packages/cli/README.md` for npm, and to resolve exact per-package dependency versions when staging `@sonnevco/*` for GitHub Packages.
- Updated `server.json` (`io.github.SonnevCo/zrea@0.1.3`) and `lhm.plugin.json` (`sonnevco-zrea@0.1.3`, LobeHub `A PREMIUM 100/100`).

## [0.1.2] - 2026-12-14

### Added
- MCP `prompts` (`probe_and_audit`, `clean_room_rebuild`), MCP `resources` (`zrea://supported-targets`, `zrea://architecture`), and server `instructions` in `@sonnevhq/zrea-mcp@0.1.1`.
- `glama.json` and `Dockerfile` for Glama container inspection and hosted browser execution.

### Fixed
- Resolved broken relative SVG asset URLs on npmjs.com by referencing raw GitHub asset URLs in `packages/cli/README.md`.
- Upgraded LobeHub `lhm.plugin.json` `deploymentOptions` (`npm` + `manual`), raising `sonnevco-zrea` to `A PREMIUM (100/100)`.

## [0.1.1] - 2026-12-13

### Added
- `server.json`, `mcpName` (`io.github.SonnevCo/zrea`), and GitHub OIDC workflow (`.github/workflows/publish-mcp-registry.yml`) for Official MCP Registry publishing.
- `.github/FUNDING.yml` supporting `some1-ops`.

## [0.1.0] - 2026-12-13

### Added
- Initial MIT open-source release of the ZREA 4-tier hybrid architecture:
  - Tier 0: Universal `skill/SKILL.md` (`4,179 B <= 6 KB`) and `zrea setup` auto-installer for Claude Code, Codex, Cursor, and Gemini CLI with `.bak` backups and `--dry-run`.
  - Tier 1: 5-tool MCP server (`probe`, `query`, `trace`, `diff`, `verify`) and 1:1 CLI (`@sonnevhq/zrea`).
  - Tier 2: Shared `127.0.0.1` local daemon + embedded fallback using native `node:sqlite` and SHA-256 content hashing, hard `max_tokens` cursor pagination, and mandatory local secret/PII redaction.
  - Tier 3: Built-in zero-dependency static analyzers (Web/Next.js/Vite/Webpack, Chrome Extensions, Electron `.asar` IPC mapper, Android APK/DEX/Hermes/Flutter/JNI, `.NET` CLR & Unity `global-metadata.dat`, PE/ELF/Mach-O/WASM headers/entropy/strings, Firmware/PCAP), isolated Playwright CDP runtime tracer, cross-version behavioral `diff`, and two-stage `--clean-room` OpenAPI 3.1/Zod + `127.0.0.1` mock + differential parity `verify` engine.
  - Reproducible benchmark harness (`pnpm bench`) and 3 runnable demos (`demo:electron`, `demo:diff`, `demo:cleanroom`).
