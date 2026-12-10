/**
 * Demo 3: Clean-Room Spec Export -> Stateful Mock Server -> Differential Parity Verification (100% Pass)
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ZreaEngine } from "../packages/analyzers/dist/index.js";
import { runVerify } from "../packages/sandbox/dist/index.js";
import { generateAllFixtures } from "../bench/fixtures.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zrea-demo3-"));
const outDir = path.join(tmp, "clean-room-out");
const engine = new ZreaEngine({ dbPath: path.join(tmp, "zrea.sqlite") });

try {
  const { webV1 } = await generateAllFixtures(path.join(tmp, "fixtures"));
  console.log("=== DEMO 3: Clean-Room Spec, Stateful Mock & Differential Parity Verification ===");

  const probe = await engine.probe({ target: webV1, clean_room: true });
  const mock = await runVerify(engine, {
    session_id: probe.session_id,
    mode: "generate_mock",
    output_dir: outDir
  });
  console.log(`1. Clean-Room Spec & Mock Generated (clean_room_verified=${mock.clean_room_verified}):`);
  for (const f of mock.generated_files) {
    console.log(`   - ${path.basename(f)}`);
  }

  const serverScript = path.join(outDir, "server.mjs");
  const parity = await runVerify(engine, {
    session_id: probe.session_id,
    mode: "diff_test",
    rebuild_cmd: `"${process.execPath}" "${serverScript}"`,
    output_dir: outDir
  });

  console.log(`2. Differential Parity Result: ${parity.summary}`);
  for (const tc of parity.parity_report?.cases ?? []) {
    console.log(`   - [${tc.passed ? "PASS" : "FAIL"}] ${tc.name} (expected ${tc.expected_status}, got ${tc.actual_status}, ${tc.latency_ms}ms)`);
  }
} finally {
  engine.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
