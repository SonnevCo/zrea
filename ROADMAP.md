# ZREA Roadmap

This roadmap tracks verified status using explicit labels: `SHIPPED`, `IMPLEMENTED, UNVERIFIED`, `IN PROGRESS`, `PLANNED`, `BLOCKED`, `DEPRECATED`.

## Completed (`SHIPPED`)
- **Core 4-Tier Zero-Bloat Architecture (`v0.1.0`):** `probe`, `query`, `trace`, `diff`, `verify` mirrored 1:1 across MCP stdio/localhost HTTP and CLI, native `node:sqlite` SHA-256 cache daemon (`127.0.0.1`), hard server-side `max_tokens` paging, and mandatory local secret/PII redaction.
- **Built-In Static Analyzers (`v0.1.0`):** Web/Next.js/Vite/Webpack bundles, Chrome MV2/MV3 extensions, Electron `.asar` IPC graphs + `BrowserWindow` posture, Android APK manifests/DEX/Hermes/Flutter/Capacitor/JNI, `.NET` CLR & Unity `global-metadata.dat`, native PE/ELF/Mach-O/WASM static triage, and firmware/PCAP header scanning.
- **Two-Stage `--clean-room` & Parity Engine (`v0.1.0`):** Abstract OpenAPI 3.1 + Zod + state machine + I/O vector export (`clean_room_verified: true`), runnable `127.0.0.1` mock server, and `verify(mode="diff_test")` differential test runner (`5/5` parity verified on fixture).
- **Public Distribution & Registries (`v0.1.1`–`v0.1.3`):** Published on npm (`@sonnevhq/zrea@0.1.3`), GitHub Packages (`@sonnevco/*`, Public), Official MCP Registry (`io.github.SonnevCo/zrea@0.1.3`), LobeHub (`A PREMIUM 100/100`), and Glama (`100%` Discovery Score, TDQS `A 4.0/5` across 5/5 tools within `3,066 B <= 3 KB`).
- **CI & Automated Verification (`v0.1.3`):** Clean GitHub Actions CI (`build`, `typecheck`, `test`, `bench`) and Dependabot configured.

## Currently In Progress (`IN PROGRESS`)
- **External Directory Reviews:** Awesome MCP Servers PR (`punkpeye/awesome-mcp-servers#22852`) and Open Source Alternative listing awaiting external maintainer review.
- **Community Launch Wave:** Technical article syndication, Show HN, and developer community feedback collection.

## Planned (`PLANNED`)
- **Expanded Static Unbundling & Deobfuscation:** Deeper optional `webcrack` / `wakaru` integration for heavily obfuscated Webpack/Vite/Next.js bundles.
- **Expanded External Decompiler Bridge Tests:** Optional integration test suites for locally installed `jadx`, `ilspycmd`, `rizin`, and Ghidra headless bridges with strict timeout guards.
- **Rich Output Schemas:** Optional MCP `outputSchema` definitions (subject to strict `<= 3 KB` protocol budget evaluation).

## Under Consideration
- **Optional Team-Shared Diff Snapshots:** Serializable cross-version diff artifacts and optional shared cache sync plugins without ever gating or paywalling the MIT local core.
- **Additional Mobile & Binary Targets:** iOS IPA static triage (`Info.plist`, Mach-O fat binaries, entitlements) and Tauri v2 capability/ACL permission extraction.
