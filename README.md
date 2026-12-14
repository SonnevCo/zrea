<p align="center">
  <a href="https://zrea.sonnev.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
      <img alt="ZREA by SONNEV — Zero-Bloat Reverse Engineer Anything" src="docs/assets/hero-dark.svg" width="100%" />
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://zrea.sonnev.com"><img src="https://img.shields.io/badge/site-zrea.sonnev.com-000000?style=flat-square&labelColor=181818&color=F9EAD6" alt="zrea.sonnev.com" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-7FC8A0?style=flat-square&labelColor=181818" alt="MIT License" /></a>
  <a href="https://www.npmjs.com/org/sonnevhq"><img src="https://img.shields.io/badge/npm-zrea%20%7C%20%40sonnevhq-A3A6AE?style=flat-square&labelColor=181818" alt="npm @sonnevhq" /></a>
  <a href="https://github.com/sonnevco"><img src="https://img.shields.io/badge/GitHub%20Packages-%40sonnevco-A3A6AE?style=flat-square&labelColor=181818" alt="GitHub Packages @sonnevco" /></a>
  <a href="https://lobehub.com/mcp/sonnevco-zrea"><img src="https://lobehub.com/badge/mcp/sonnevco-zrea" alt="LobeHub MCP" /></a>
  <a href="https://glama.ai/mcp/servers/SonnevCo/zrea"><img src="https://img.shields.io/badge/Glama-MCP%20Server-F9EAD6?style=flat-square&labelColor=181818" alt="Glama MCP Server" /></a>
  <img src="https://img.shields.io/badge/MCP%20Schema-3%2C066%20B%20(%3C%3D3KB)-7FC8A0?style=flat-square&labelColor=181818" alt="3,066 B Annotated MCP Schema" />
  <img src="https://img.shields.io/badge/SKILL.md-4%2C179%20B-7FC8A0?style=flat-square&labelColor=181818" alt="4,179 B SKILL.md" />
  <img src="https://img.shields.io/badge/Node-%3E%3D20.12-F5F1EA?style=flat-square&labelColor=181818" alt="Node >= 20.12" />
</p>

<p align="center">
  <strong>Deconstruct any app. Zero token bloat. Verified clean-room rebuilds.</strong><br />
  Built by <a href="https://sonnev.com"><strong>SONNEV</strong></a> · Maintained by <a href="https://github.com/some1-ops"><code>some1-ops</code></a> · <a href="https://zrea.sonnev.com">zrea.sonnev.com</a> · <a href="https://contact.sonnev.com/docs/zrea/overview">Docs</a>
</p>

---

**ZREA** (*Zero-Bloat Reverse Engineer Anything*) is an open-source, cross-platform (Windows, macOS, Linux) reverse-engineering engine designed for AI coding agents (**Claude Code, Codex, Cursor, Gemini CLI**). It combines a **4,179-byte universal `SKILL.md`**, a **3,066-byte (`<= 3 KB`) fully annotated 5-tool MCP server and CLI**, a **shared `127.0.0.1` SQLite cache daemon**, **mandatory local secret/PII redaction**, **cross-version behavioral diffing**, and **two-stage clean-room parity verification**—with zero forced browser disruption and zero local paywalls.

## 30-Second Quickstart

```bash
# 1. Auto-register ZREA (5-tool MCP + SKILL.md) for Claude Code, Codex, Cursor, and Gemini CLI
#    Creates timestamped .bak backups automatically; preview first with --dry-run
npx @sonnevhq/zrea setup --dry-run
npx @sonnevhq/zrea setup

# 2. Check Node, SQLite, MCP/skill budgets, and optional external RE engines (winget / brew / apt)
npx @sonnevhq/zrea doctor

# 3. Fingerprint any app, bundle, ASAR, APK, .NET assembly, native binary, or URL
npx @sonnevhq/zrea probe ./path/to/app.asar --json
```

### Live Demo Capture (`probe` → `query` → `diff` → `verify`)

<p align="center">
  <img src="docs/assets/demo-terminal.svg" alt="ZREA live demo capture showing Electron IPC mapping, v1-to-v2 diffing, and clean-room differential parity" width="100%" />
</p>

Run all three demos locally against reproducible fixtures:
```bash
pnpm demo:electron   # Electron .asar -> Main<->Preload<->Renderer IPC map + BrowserWindow security posture
pnpm demo:diff       # v1 vs v2 web bundle -> added endpoints, hidden feature flags & SDK migration
pnpm demo:cleanroom  # Clean-room spec -> stateful 127.0.0.1 mock -> 5/5 (100%) differential parity pass
```

---

## Why ZREA? (Grounded Comparison)

| Capability | **ZREA (SONNEV)** | Heavy 200+ Tool MCPs (e.g. REA*) | Skill-Only Guides (e.g. leanrea*) | Single-Engine MCPs (Ghidra/IDA/r2) |
| :--- | :---: | :---: | :---: | :---: |
| **MCP Tool Count** | **5 tools** | 200+ tools | 0 (shell-only) | 20–60 tools |
| **MCP JSON Schema Footprint** | **3,066 B (~902 tokens, 100% annotated)** | ~3.35 MB* | N/A | Varies |
| **Universal `SKILL.md` Footprint** | **4,179 B (~1,228 tokens)** | N/A | ~8 KB* | N/A |
| **Shared Persistent SQLite Cache** | **Yes (`5.35 ms` hit)** | Session-scoped | No | Project-scoped |
| **Hard Server-Side `max_tokens` Cap** | **Yes (1500 def / 4000 max)** | Varies | Manual | Rare |
| **Zero-Chrome-Disruption CDP Trace** | **Isolated `userDataDir`** | Often kills Chrome | Manual | No |
| **Cross-Version Behavioral `diff`** | **Built-in** | Manual | Manual | Binary-only |
| **Two-Stage `--clean-room` & `diff_test`** | **Built-in (100% tested)** | No | No | No |
| **Mandatory Local Secret/PII Redaction** | **On by default** | Optional / manual | Manual | No |
| **Web + Electron + APK + .NET + Native** | **Unified built-in static tier** | Multi-tool setup | Manual CLI | Native-only |
| **Windows Native Verification** | **Tested on `win32/x64`** | Setup friction | POSIX-leaning | Heavy setup |

*\*Caveat: External baseline figures (`~3.35 MB` for 200+ tool MCPs and `~8 KB` for skill-only guides) reference public project specifications. All ZREA measurements below were collected live via `pnpm bench` on Windows (`win32/x64`), Node `v24.11.1`, `node:sqlite`.*

---

## 4-Tier Zero-Bloat Hybrid Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="ZREA 4-Tier Zero-Bloat Hybrid Architecture" width="100%" />
</p>

### The 5-Tool MCP Surface (Mirrored 1:1 in the CLI)

| # | Tool / Command | Purpose & Enforcement |
| :---: | :--- | :--- |
| **1** | `probe` | Magic-byte & stack fingerprinting, SDK detection, SHA-256 content-hashed SQLite indexing. |
| **2** | `query` | Cursor-paginated slicing over `manifest`, `endpoints`, `ipc`, `configs`, `sdk_usage`, `symbols`, `strings`, `ast`, `decompile`, `call_graph` with hard `max_tokens` cap & `--clean-room` stripping. |
| **3** | `trace` | Runtime network/IPC capture (`web_cdp` isolated Playwright profile, `electron_ipc`, `http_proxy`, passive `frida`) with local secret/PII redaction ON by default. |
| **4** | `diff` | Structured behavioral changelog comparing `target_a` vs `target_b` across `endpoints`, `feature_flags`, `ipc`, `sdks`, `permissions`, `security`, and `symbols`. |
| **5** | `verify` | Clean-room spec exporter (`generate_spec`: `spec.md`, OpenAPI 3.1, Zod, state machine, I/O vectors), stateful `127.0.0.1` mock/RL server (`generate_mock`), and differential parity runner (`diff_test`). |

---

## Supported Targets

| Target Stack | Built-In Fast Static Tier (Zero External Tools) | Optional Lazy External Bridges (`zrea doctor`) |
| :--- | :--- | :--- |
| **Web / Next.js / Vite / Webpack** | Bundle slicer, source maps, REST/GraphQL/tRPC/WS routes, feature flags, 18+ SDKs | `playwright` (isolated CDP), `ripgrep` |
| **Electron Desktop (`.asar`)** | `@electron/asar` inspection, `ipcMain` ↔ `contextBridge` ↔ `ipcRenderer` map, `BrowserWindow` security audit | `playwright`, `ripgrep` |
| **Chrome Extensions (MV2 / MV3)** | `manifest.json` parser, permissions/host permissions, service worker & API scan | `ripgrep` |
| **Android (APK / AAB)** | Pure-Node ZIP, `AndroidManifest.xml` permissions/components, DEX scan, Hermes/Flutter/Capacitor/Unity/JNI detector | `jadx`, `apktool`, passive `frida` |
| **.NET CLR & Unity IL2CPP** | PE CLR COM descriptor + `global-metadata.dat` header/type/string extractor | `ilspycmd`, `Il2CppDumper`, `Cpp2IL` |
| **Native PE / ELF / Mach-O / WASM** | Pure-TS headers, architecture, section Shannon entropy, imports, exports, printable strings (<2s) | `rizin`/`r2`, `llvm-objdump`, Ghidra headless, IDA, Hopper, Binary Ninja |
| **Firmware & Network Captures** | SquashFS/Gzip/uImage/CPIO/ELF magic scanner + PCAP/PCAPNG HTTP extraction | `binwalk`, `tshark`, `mitmproxy` |

---

## Live-Measured Benchmarks (`pnpm bench`)

Measured locally on **Windows (`win32/x64`), Node `v24.11.1`, `node:sqlite`** against reproducible fixtures in [bench/fixtures.mjs](bench/fixtures.mjs):

| Benchmark | Measured Result | Notes |
| :--- | :---: | :--- |
| **MCP Tool Catalog (all 5 tools)** | **3,066 bytes** | ~902 est. tokens (strictly `<= 3 KB`, 100% param docs & MCP annotations) |
| **Universal `skill/SKILL.md`** | **4,179 bytes** | ~1,228 est. tokens (strictly `<= 6 KB`) |
| **Electron `.asar` Cached Probe** | **5.35 ms** | SQLite SHA-256 cache hit (cold: `1,360.9 ms`) |
| **Electron IPC Graph Query** | **3.29 ms** | 5 bidirectional channels + `contextBridge` mapped |
| **Web Endpoints Sliced Query** | **3.64 ms** | 657 tokens vs 1,632 naive fixture tokens (59.7% reduction; >99% on multi-MB bundles) |
| **Android APK Static Triage** | **135.16 ms** | Manifest, permissions, DEX, Hermes & JNI with zero external tools |
| **Native WASM Static Triage** | **448.90 ms** | Pure-TS sections, entropy, exports & strings |
| **v1 vs v2 Behavioral Diff** | **1,269.57 ms** | 13 behavioral changes across endpoints, feature flags & SDKs |
| **Clean-Room Spec + Mock Gen** | **24.32 ms** | `clean_room_verified: true` (zero verbatim source) |
| **Differential Parity Verification** | **898.39 ms** | **100% pass rate** (5/5 HTTP vectors) |

> **Caveat:** Benchmarks execute against synthetic fixtures using ZREA's zero-dependency static engines (no external Ghidra/jadx/Playwright binaries installed on the test host). Larger real-world targets increase cold probe time proportionally while cached SQLite queries remain single-digit milliseconds.

---

## Security, Local Redaction & Clean-Room Boundaries

- **Mandatory Local Redaction (ON by default):** Scrubs JWTs, Bearer/Basic auth, API keys (`sk_`, `ghp_`, `AIza`, AWS `AKIA`, etc.), session cookies, `Authorization` headers, PEM private keys, and emails into deterministic placeholders (`[REDACTED_JWT_1]`) locally before output.
- **Two-Stage `--clean-room` Mode:** Strips verbatim source code and decompiled snippets, outputting only abstract behavioral contracts (`spec.md`, `openapi.json`, `schemas.ts`, `state-machine.json`, `io-vectors.json`) validated with `clean_room_verified: true`.
- **Loopback Isolation & Safe Spawning:** Local daemon and generated mock servers bind strictly to `127.0.0.1`. External tools run via `execFile` with explicit argument arrays and timeouts—never shell-interpolated strings.
- **Optional Scope Allowlist:** Restrict analyzed paths or disable remote URLs via `~/.zrea/config.json`.

---

## MCP Directories & Online Inspector

- **Glama MCP Server Listing:** [glama.ai/mcp/servers/SonnevCo/zrea](https://glama.ai/mcp/servers/SonnevCo/zrea) — browse ZREA's 5 tools, inspect its quality score, or test it online with [MCP Inspector](https://glama.ai/mcp/inspector) before installing locally.
- **LobeHub MCP Marketplace:** [lobehub.com/mcp/sonnevco-zrea](https://lobehub.com/mcp/sonnevco-zrea)
- **Open Source Alternative:** Listed alongside open-source developer tools on [Open Source Alternative](https://opensourcealternative.dev).

---

## Documentation, Support & Legal

- **Website:** [zrea.sonnev.com](https://zrea.sonnev.com)
- **Hosted Docs & FAQ:** [contact.sonnev.com/docs/zrea/overview](https://contact.sonnev.com/docs/zrea/overview) · [contact.sonnev.com/faq/zrea](https://contact.sonnev.com/faq/zrea)
- **Repository Guides:** [Architecture](docs/ARCHITECTURE.md) · [Clean-Room Workflow](docs/CLEAN-ROOM.md) · [Custom Adapters](docs/ADAPTERS.md) · [Case Studies](docs/CASE-STUDIES.md) · [FAQ](docs/FAQ.md)
- **Security & Legal:** [SECURITY.md](SECURITY.md) · [Terms of Service](https://contact.sonnev.com/legal/terms#zrea) · [Privacy Policy](https://contact.sonnev.com/legal/privacy#zrea)

---

## More by SONNEV

| Product | Description | Link |
| :--- | :--- | :--- |
| **Sonnev** | Parent company building foundational systems for autonomous agents & operations | [sonnev.com](https://sonnev.com) |
| **Gate** | Deterministic policy barrier, human approvals & cryptographic audit receipts for AI agents | [gate.sonnev.com](https://gate.sonnev.com) |
| **Nodal** | Universal AI capability registry, 1,663+ indexed skills & MCP servers | [nodal.sonnev.com](https://nodal.sonnev.com) |
| **ZREA** | Zero-bloat 5-tool MCP reverse-engineering engine & clean-room parity verifier | [zrea.sonnev.com](https://zrea.sonnev.com) |
| **Ghostwriter** | Strategic high-stakes communication & reply intelligence engine | [ghostwriter.sonnev.com](https://ghostwriter.sonnev.com) |
| **Messiah** | Personal AI assistant taking real actions in chat with explicit approvals | [messiah.sonnev.com](https://messiah.sonnev.com) |
| **Campwork** | Curated university student freelance marketplace with milestone escrow | [campwork.site](https://campwork.site) |
| **ScaleWithMotion** | Video production studio & social automation systems | [scalewithmotion.sonnev.com](https://scalewithmotion.sonnev.com) |

---

## Credits & License

Built and developed by **[SONNEV](https://sonnev.com)** ([github.com/sonnevco](https://github.com/sonnevco) · [@sonnevhq](https://x.com/sonnevhq) · [npm @sonnevhq](https://www.npmjs.com/org/sonnevhq)).  
Maintained by **[`some1-ops`](https://github.com/some1-ops)**.  
Licensed under the **[MIT License](LICENSE)** — completely free local CLI, MCP server, skill, analyzers, and clean-room sandbox with no local paywalls or telemetry lock-in.
