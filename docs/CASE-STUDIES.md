# ZREA Worked Case Studies

All three case studies below correspond to runnable demo scripts in `demos/`.

## Case Study 1: Electron Desktop App Architecture & IPC Map
Run: `pnpm demo:electron` (`node demos/demo-1-electron-ipc.mjs`)

1. `probe` identifies `acme-desktop.asar` via Chromium Pickle ASAR magic bytes without extracting the archive to disk.
2. `ElectronAnalyzer` maps every `ipcMain.handle/on` ↔ `contextBridge.exposeInMainWorld` ↔ `ipcRenderer.invoke/send` channel and audits `BrowserWindow` security flags (`contextIsolation`, `nodeIntegration`, `sandbox`, `webSecurity`).
3. `query(session_id, "ipc", "*", max_tokens=1200)` returns the complete bidirectional IPC graph in a single sub-1500-token call.
4. Re-probing the same `.asar` hits the content-hashed SQLite cache in milliseconds.

## Case Study 2: Cross-Version Behavioral Diff (v1 → v2)
Run: `pnpm demo:diff` (`node demos/demo-2-version-diff.mjs`)

1. `diff(webV1, webV2, focus=["endpoints", "feature_flags", "sdks"])` indexes both versions and computes a structured behavioral changelog.
2. Surfaces newly shipped hidden feature flags (`ai_copilot_v2`, `realtime_collab`), retired flags (`legacy_csv_export`), added endpoints (`POST /api/v2/copilot/run`, `GET /api/v2/collab/rooms`, `tRPC copilot.stream`), and analytics SDK migration (`Mixpanel` → `PostHog`).
3. Sensitive credentials injected into v1 (JWT + Stripe test key) are automatically scrubbed before ever reaching output.

## Case Study 3: Clean-Room Spec, Stateful Mock & Differential Parity
Run: `pnpm demo:cleanroom` (`node demos/demo-3-clean-room-parity.mjs`)

1. `probe(webV1, clean_room=true)` indexes only behavioral contracts.
2. `verify(session_id, mode="generate_mock")` outputs `spec.md` (verified zero verbatim source), `openapi.json` (OpenAPI 3.1), `schemas.ts` (Zod), `state-machine.json`, `io-vectors.json`, and a runnable loopback-only (`127.0.0.1`) stateful `server.mjs`.
3. `verify(session_id, mode="diff_test", rebuild_cmd=...)` launches the rebuilt server on an ephemeral loopback port, replays every I/O vector, validates status codes and recursive JSON response schemas, and reports **100% parity pass**.
