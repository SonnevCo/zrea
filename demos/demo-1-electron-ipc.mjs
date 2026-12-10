/**
 * Demo 1: Electron .asar App -> Full Architecture + Main<->Preload<->Renderer IPC Map under Token Budget
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ZreaEngine } from "../packages/analyzers/dist/index.js";
import { generateAllFixtures } from "../bench/fixtures.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zrea-demo1-"));
const engine = new ZreaEngine({ dbPath: path.join(tmp, "zrea.sqlite") });

try {
  const { electronAsar } = await generateAllFixtures(path.join(tmp, "fixtures"));
  console.log("=== DEMO 1: Electron ASAR Architecture & IPC Map ===");

  const probe = await engine.probe({ target: electronAsar, goal: "Map IPC channels and security posture" });
  console.log("1. Probe X-Ray:", JSON.stringify({
    session_id: probe.session_id,
    target_type: probe.target_type,
    frameworks: probe.frameworks,
    detected_sdks: probe.detected_sdks,
    cached: probe.cached
  }, null, 2));

  const ipc = await engine.query({ session_id: probe.session_id, kind: "ipc", selector: "*", max_tokens: 1200 });
  console.log(`2. IPC Map (${ipc.returned_count} items, ~${ipc.estimated_tokens} tokens <= 1200):`);
  for (const item of ipc.items) {
    console.log(`   - [${item.evidence}] ${item.name}: ${item.summary}`);
  }

  const sec = await engine.query({ session_id: probe.session_id, kind: "configs", selector: "BrowserWindow", max_tokens: 600 });
  console.log("3. BrowserWindow Security Posture:");
  for (const item of sec.items) {
    console.log(`   - ${item.summary}`);
  }
} finally {
  engine.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
