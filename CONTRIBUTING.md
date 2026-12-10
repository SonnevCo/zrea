# Contributing to ZREA

Thank you for contributing to **ZREA** (*Zero-Bloat Reverse Engineer Anything*), built by **SONNEV** (`github.com/sonnevco`) and maintained by `some1-ops`.

## Local Development
```bash
pnpm install
pnpm typecheck
pnpm test
pnpm build
node packages/cli/dist/index.js doctor
```

## Engineering Standards
1. **Strict TypeScript (`strict: true`) & Cross-Platform Safety:** All code must pass on Windows (`win32`), macOS, and Linux using `path.join` / `path.resolve` and `safeExecFile` (no shell injection).
2. **Schema & Skill Budgets:** Keep the 5-tool MCP schema `<= 3 KB` (3,072 bytes) and `skill/SKILL.md <= 6 KB` (6,144 bytes). Automated Vitest suites enforce both limits.
3. **Redaction & Clean-Room Integrity:** Every new analyzer must respect `ctx.cleanRoom` and never bypass `@sonnevhq/zrea-core` redaction.
4. **Adding Target Adapters:** See [docs/ADAPTERS.md](docs/ADAPTERS.md) for the `AnalyzerPlugin` interface.
