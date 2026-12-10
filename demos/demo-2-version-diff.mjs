/**
 * Demo 2: v1 vs v2 App Diff -> Hidden Feature Flags, New Endpoints & SDK Changelog
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ZreaEngine } from "../packages/analyzers/dist/index.js";
import { runDiff } from "../packages/sandbox/dist/index.js";
import { generateAllFixtures } from "../bench/fixtures.mjs";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "zrea-demo2-"));
const engine = new ZreaEngine({ dbPath: path.join(tmp, "zrea.sqlite") });

try {
  const { webV1, webV2 } = await generateAllFixtures(path.join(tmp, "fixtures"));
  console.log("=== DEMO 2: Cross-Version Behavioral Diff (v1 -> v2) ===");

  const diff = await runDiff(engine, {
    target_a: webV1,
    target_b: webV2,
    focus: ["endpoints", "feature_flags", "sdks"],
    max_tokens: 1500
  });

  console.log(`Summary: +${diff.summary.added} added, -${diff.summary.removed} removed, ~${diff.summary.modified} modified (~${diff.estimated_tokens} tokens)`);
  for (const c of diff.changes) {
    console.log(`   - ${c.summary} [evidence=${c.evidence}]`);
  }
} finally {
  engine.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
