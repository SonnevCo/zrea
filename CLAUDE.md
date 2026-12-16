# Claude Code Instructions

Read and follow [AGENTS.md](./AGENTS.md) in this repository root before making any changes.

Key quick reminders:
- Public MIT repository (`SonnevCo/zrea`): never commit private marketing site code (`sonnev-zrea-web`), internal ops docs, or secrets.
- Keep the 5-tool MCP schema strictly `<= 3,072` bytes with 100% parameter descriptions + MCP annotations, and `skill/SKILL.md` strictly `<= 6,144` bytes.
- Verify with `pnpm build && pnpm typecheck && pnpm test && pnpm bench` before committing, and update `CHANGELOG.md` / `ROADMAP.md` / `README.md` when behavior changes.
