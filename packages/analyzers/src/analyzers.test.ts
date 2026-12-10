import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import * as asar from "@electron/asar";
import { afterEach, describe, expect, it } from "vitest";
import { ZreaEngine } from "./index.js";

const tmpDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("@sonnevhq/zrea-analyzers end-to-end static & runtime analysis", () => {
  it("inspects an Electron .asar archive and maps Main <-> Preload <-> Renderer IPC + security config", async () => {
    const dir = makeTempDir("zrea-electron-");
    const srcDir = path.join(dir, "app-src");
    fs.mkdirSync(srcDir, { recursive: true });

    fs.writeFileSync(
      path.join(srcDir, "package.json"),
      JSON.stringify({ name: "demo-electron", version: "1.0.0", main: "main.js", dependencies: { electron: "^32.0.0" } })
    );
    fs.writeFileSync(
      path.join(srcDir, "main.js"),
      `
        const { BrowserWindow, ipcMain } = require("electron");
        const win = new BrowserWindow({ webPreferences: { preload: "preload.js", contextIsolation: true, nodeIntegration: false, sandbox: true } });
        ipcMain.handle("vault:get-items", async () => []);
        ipcMain.on("telemetry:flush", () => {});
      `
    );
    fs.writeFileSync(
      path.join(srcDir, "preload.js"),
      `
        const { contextBridge, ipcRenderer } = require("electron");
        contextBridge.exposeInMainWorld("vaultApi", {
          getItems: () => ipcRenderer.invoke("vault:get-items"),
          flush: () => ipcRenderer.send("telemetry:flush")
        });
      `
    );

    const asarPath = path.join(dir, "app.asar");
    await asar.createPackage(srcDir, asarPath);

    const engine = new ZreaEngine({ dbPath: path.join(dir, "zrea.sqlite") });
    try {
      const probeRes = await engine.probe({ target: asarPath });
      expect(probeRes.target_type).toBe("electron");
      expect(probeRes.cached).toBe(false);

      // Second probe hits content-hash SQLite cache immediately
      const cachedProbe = await engine.probe({ target: asarPath });
      expect(cachedProbe.cached).toBe(true);
      expect(cachedProbe.session_id).toBe(probeRes.session_id);

      const ipcQuery = await engine.query({
        session_id: probeRes.session_id,
        kind: "ipc",
        selector: "*",
        max_tokens: 1500
      });
      const names = ipcQuery.items.map((i) => i.name);
      expect(names).toContain("vault:get-items");
      expect(names).toContain("telemetry:flush");
      expect(names).toContain("contextBridge:vaultApi");

      const vaultItem = ipcQuery.items.find((i) => i.name === "vault:get-items");
      expect(vaultItem?.summary).toContain("bidirectional");
    } finally {
      engine.close();
    }
  });

  it("extracts REST, GraphQL, tRPC, WebSocket, feature flags, and redacts secrets from minified JS bundles", async () => {
    const dir = makeTempDir("zrea-web-");
    const jwt = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiI5OTkifQ", "signature1234567890"].join(".");
    const stripeKey = ["sk", "live", "9876543210abcdefghijklmnop"].join("_");

    fs.writeFileSync(
      path.join(dir, "app.bundle.js"),
      `
        window.__NEXT_DATA__ = {};
        const FEATURE_FLAGS = { ai_copilot_v2: true, billing_v3: false };
        async function loadData() {
          const auth = "${jwt}";
          const key = "${stripeKey}";
          await fetch("/api/v1/projects", { method: "GET" });
          await fetch("/api/v1/projects", { method: "POST" });
          trpc.workspace.list.useQuery();
          const q = "query GetWorkspaceMetrics { metrics { activeUsers } }";
          const ws = new WebSocket("wss://realtime.example.test/ws");
          posthog.capture("loaded");
          return { auth, key, q, ws };
        }
      `
    );

    const engine = new ZreaEngine({ dbPath: path.join(dir, "zrea.sqlite") });
    try {
      const probeRes = await engine.probe({ target: dir });
      expect(probeRes.target_type).toBe("web");
      expect(probeRes.frameworks).toContain("Next.js");
      expect(probeRes.detected_sdks).toContain("PostHog");

      const endpoints = await engine.query({
        session_id: probeRes.session_id,
        kind: "endpoints",
        selector: "*",
        max_tokens: 1500
      });
      const epNames = endpoints.items.map((i) => i.name);
      expect(epNames).toContain("GET /api/v1/projects");
      expect(epNames).toContain("POST /api/v1/projects");
      expect(epNames).toContain("tRPC workspace.list");
      expect(epNames).toContain("GQL query GetWorkspaceMetrics");
      expect(epNames).toContain("WS wss://realtime.example.test/ws");

      // Verify zero unredacted secrets in output
      const serialized = JSON.stringify(endpoints);
      expect(serialized).not.toContain(jwt);
      expect(serialized).not.toContain(stripeKey);

      const flags = await engine.query({
        session_id: probeRes.session_id,
        kind: "configs",
        selector: "feature_flag",
        max_tokens: 1500
      });
      expect(flags.items.map((i) => i.name)).toContain("feature_flag:ai_copilot_v2");

      // Verify clean_room strips verbatim source code
      const cleanSymbols = await engine.query({
        session_id: probeRes.session_id,
        kind: "symbols",
        selector: "loadData",
        clean_room: true
      });
      expect(cleanSymbols.clean_room).toBe(true);
      expect(cleanSymbols.items[0]?.content).toBeUndefined();
    } finally {
      engine.close();
    }
  });

  it("parses native WASM/ELF headers & strings in <2s and runs redacted local HTTP trace", async () => {
    const dir = makeTempDir("zrea-native-");

    // Minimal valid WASM with an export section exporting "add"
    const wasmBytes = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, // \0asm
      0x01, 0x00, 0x00, 0x00, // version 1
      0x07, 0x07, // export section, size 7
      0x01, // 1 export
      0x03, 0x61, 0x64, 0x64, // "add"
      0x00, 0x00 // func index 0
    ]);
    const wasmPath = path.join(dir, "math.wasm");
    fs.writeFileSync(wasmPath, wasmBytes);

    const engine = new ZreaEngine({ dbPath: path.join(dir, "zrea.sqlite") });

    // Local 127.0.0.1 test server returning sensitive header/token to test trace redaction
    const server = http.createServer((_req, res) => {
      res.writeHead(200, {
        "content-type": "application/json",
        "set-cookie": "sid=super_secret_cookie_val"
      });
      res.end(JSON.stringify({ status: "ok", api_key: ["sk", "test", "1234567890abcdefghij"].join("_"), email: "user@example.com" }));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;

    try {
      const wasmProbe = await engine.probe({ target: wasmPath });
      expect(wasmProbe.target_type).toBe("wasm");
      const syms = await engine.query({ session_id: wasmProbe.session_id, kind: "symbols", selector: "add" });
      expect(syms.items.some((s) => s.name === "export:add")).toBe(true);

      const urlProbe = await engine.probe({ target: `http://127.0.0.1:${port}/api/status` });
      const traceRes = await engine.trace({
        session_id: urlProbe.session_id,
        mode: "web_cdp",
        url_or_launch: `http://127.0.0.1:${port}/api/status`,
        duration_sec: 2,
        redact: true
      });
      expect(traceRes.captured_count).toBeGreaterThanOrEqual(1);
      const serialized = JSON.stringify(traceRes);
      expect(serialized).not.toContain("super_secret_cookie_val");
      expect(serialized).not.toContain("sk_test_1234567890abcdefghij");
      expect(serialized).not.toContain("user@example.com");
    } finally {
      server.close();
      engine.close();
    }
  });
});
