# ZREA Frequently Asked Questions

## General & Token Efficiency

### Why does ZREA expose only 5 MCP tools instead of 200+?
Large MCP catalogs consume tens of thousands of tokens before an agent reads a single line of user context. ZREA routes all static, runtime, diffing, and clean-room verification workflows through five progressive tools (`probe`, `query`, `trace`, `diff`, `verify`) whose entire combined, 100%-annotated JSON schema is **3,066 bytes (~902 tokens, strictly `<= 3 KB`)**, paired with a **4,179-byte `SKILL.md`**.

### Can I use ZREA without MCP?
Yes. Every MCP tool mirrors a first-class CLI command (`zrea probe`, `zrea query`, `zrea trace`, `zrea diff`, `zrea verify`) outputting structured JSON when `--json` is passed.

### Which AI coding agents are supported by `zrea setup`?
`zrea setup` detects and configures **Claude Code**, **Codex**, **Cursor**, and **Gemini CLI**, registering both the 5-tool MCP server and `skill/SKILL.md`. It creates timestamped `.bak` backups before modifying existing configuration files and supports `--dry-run` previews.

## Installation & External Tools

### Do I need Ghidra, jadx, ilspycmd, or Playwright installed to use ZREA?
No. ZREA includes fast built-in static engines for Web/JS bundles, source maps, Electron `.asar` archives, Chrome extensions, Android APK manifests/DEX, .NET CLR & Unity `global-metadata.dat`, native PE/ELF/Mach-O/WASM binaries, and firmware/PCAP headers. Optional heavy engines are detected dynamically via `zrea doctor`, which prints exact install commands for Windows (`winget`), macOS (`brew`), and Linux (`apt`).

### Will `trace(mode="web_cdp")` kill my Chrome browser?
No. ZREA launches Playwright Chromium with an isolated temporary `userDataDir` and cleans it up when capture completes. Your primary browser stays untouched.

## Security, Privacy & Clean-Room Usage

### How does mandatory local redaction work?
Before outputs leave your machine via MCP stdout or CLI output, `@sonnevhq/zrea-core` scrubs JWTs, Bearer/Basic auth headers, API keys (`sk_`, `ghp_`, `AIza`, AWS `AKIA`, Slack `xox*`), cookies, `Authorization` headers, PEM private keys, emails, and SSN-like patterns into deterministic placeholders (`[REDACTED_JWT_1]`).

### How does `--clean-room` mode prevent source contamination?
In `--clean-room` mode, `query` omits verbatim source/decompiled code, and `verify(mode="generate_spec")` writes only abstract behavioral contracts (`spec.md`, `openapi.json`, `schemas.ts`, `state-machine.json`, `io-vectors.json`) validated with `clean_room_verified: true`. A separate builder can then implement from the abstract spec alone and confirm behavior via `verify(mode="diff_test")`.

### Does ZREA send telemetry or require an account?
No. The local CLI, daemon (`127.0.0.1`), SQLite store, analyzers, MCP server, and mock sandbox run 100% locally with zero forced telemetry and MIT licensing. See SONNEV's [Privacy Policy](https://contact.sonnev.com/legal/privacy#zrea) and [Terms of Service](https://contact.sonnev.com/legal/terms#zrea).
