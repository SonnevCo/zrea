## Summary
Describe what changed and why.

## Documentation & Maintenance Impact Checklist
Check all that apply (leave unchecked if internal-only with no external impact):
- [ ] Updated `README.md` / `docs/*.md` / `skill/SKILL.md` for changed CLI flags, MCP tools, or supported targets
- [ ] Updated `CHANGELOG.md` (and `ROADMAP.md` if milestone status changed)
- [ ] Verified 5-tool MCP schema stays `<= 3,072` bytes with 100% parameter descriptions and MCP annotations (`pnpm test`)
- [ ] Verified `skill/SKILL.md` stays `<= 6,144` bytes (`pnpm test`)
- [ ] Ran `pnpm bench` if performance or footprint numbers changed (no fabricated numbers)
- [ ] Verified zero private marketing site files, internal ops notes, or secrets are staged
- [ ] Noted any required cross-repo sync (`sonnev-zrea-web`, `contact-sonnev`, `sonnev-web`, `sonnev-nodal`)

## Verification
- [ ] `pnpm build`
- [ ] `pnpm typecheck`
- [ ] `pnpm test`
