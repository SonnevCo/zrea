import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { estimateTokens } from "../packages/core/dist/index.js";
import { ZreaEngine } from "../packages/analyzers/dist/index.js";
import { runDiff, runVerify } from "../packages/sandbox/dist/index.js";
import { measureToolSchemaBytes, ZREA_MCP_TOOLS } from "../packages/mcp/dist/index.js";
import { generateAllFixtures } from "./fixtures.mjs";

async function main() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "zrea-bench-"));
  const fixturesDir = path.join(workDir, "fixtures");
  const outDir = path.join(workDir, "verify-out");
  const dbPath = path.join(workDir, "bench.sqlite");

  const fixtures = await generateAllFixtures(fixturesDir);
  const engine = new ZreaEngine({ dbPath });

  try {
    // 1. Measure schema & skill byte/token footprint
    const mcpSchemaBytes = measureToolSchemaBytes();
    const mcpSchemaTokens = estimateTokens(JSON.stringify(ZREA_MCP_TOOLS));
    const skillPath = path.resolve(process.cwd(), "skill/SKILL.md");
    const skillBytes = fs.statSync(skillPath).size;
    const skillTokens = estimateTokens(fs.readFileSync(skillPath, "utf8"));

    // 2. Benchmark cold probe vs cached probe on Electron ASAR
    const t0 = performance.now();
    const electronProbe = await engine.probe({ target: fixtures.electronAsar });
    const electronColdMs = Math.round((performance.now() - t0) * 100) / 100;

    const t1 = performance.now();
    const electronCached = await engine.probe({ target: fixtures.electronAsar });
    const electronCachedMs = Math.round((performance.now() - t1) * 100) / 100;

    // 3. Benchmark Electron IPC query
    const t2 = performance.now();
    const electronIpc = await engine.query({
      session_id: electronProbe.session_id,
      kind: "ipc",
      selector: "*",
      max_tokens: 1500
    });
    const electronQueryMs = Math.round((performance.now() - t2) * 100) / 100;

    // 4. Benchmark Web bundle probe + token savings vs naive dump
    const rawBundleText = fs.readFileSync(path.join(fixtures.webV1, "app.v1.min.js"), "utf8");
    const naiveBundleTokens = estimateTokens(rawBundleText);

    const t3 = performance.now();
    const webProbe = await engine.probe({ target: fixtures.webV1, clean_room: true });
    const webProbeMs = Math.round((performance.now() - t3) * 100) / 100;

    const t4 = performance.now();
    const webEndpoints = await engine.query({
      session_id: webProbe.session_id,
      kind: "endpoints",
      selector: "*",
      max_tokens: 1500
    });
    const webQueryMs = Math.round((performance.now() - t4) * 100) / 100;

    // 5. Benchmark APK & WASM probes
    const tApk = performance.now();
    const apkProbe = await engine.probe({ target: fixtures.apkPath });
    const apkMs = Math.round((performance.now() - tApk) * 100) / 100;

    const tWasm = performance.now();
    const wasmProbe = await engine.probe({ target: fixtures.wasmPath });
    const wasmMs = Math.round((performance.now() - tWasm) * 100) / 100;

    // 6. Benchmark v1 vs v2 behavioral diff
    const t5 = performance.now();
    const diffRes = await runDiff(engine, {
      target_a: fixtures.webV1,
      target_b: fixtures.webV2,
      focus: ["endpoints", "feature_flags", "sdks"],
      max_tokens: 1500
    });
    const diffMs = Math.round((performance.now() - t5) * 100) / 100;

    // 7. Benchmark clean-room mock generation + differential parity verification
    const t6 = performance.now();
    const mockRes = await runVerify(engine, {
      session_id: webProbe.session_id,
      mode: "generate_mock",
      output_dir: outDir
    });
    const mockGenMs = Math.round((performance.now() - t6) * 100) / 100;

    const t7 = performance.now();
    const serverScript = path.join(outDir, "server.mjs");
    const parityRes = await runVerify(engine, {
      session_id: webProbe.session_id,
      mode: "diff_test",
      rebuild_cmd: `"${process.execPath}" "${serverScript}"`,
      output_dir: outDir
    });
    const diffTestMs = Math.round((performance.now() - t7) * 100) / 100;

    const results = {
      environment: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        sqlite_backend: engine.store.backend
      },
      footprint: {
        mcp_tools: ZREA_MCP_TOOLS.length,
        mcp_schema_bytes: mcpSchemaBytes,
        mcp_schema_est_tokens: mcpSchemaTokens,
        skill_md_bytes: skillBytes,
        skill_md_est_tokens: skillTokens
      },
      timings_ms: {
        electron_probe_cold: electronColdMs,
        electron_probe_cached: electronCachedMs,
        electron_ipc_query: electronQueryMs,
        web_v1_probe: webProbeMs,
        web_v1_endpoints_query: webQueryMs,
        apk_probe: apkMs,
        wasm_probe: wasmMs,
        v1_vs_v2_diff: diffMs,
        clean_room_mock_gen: mockGenMs,
        differential_parity_test: diffTestMs
      },
      efficiency: {
        naive_web_bundle_tokens: naiveBundleTokens,
        zrea_endpoints_query_tokens: webEndpoints.estimated_tokens,
        token_reduction_pct: Math.round((1 - webEndpoints.estimated_tokens / Math.max(1, naiveBundleTokens)) * 1000) / 10,
        electron_cache_hit: electronCached.cached,
        electron_ipc_channels_found: electronIpc.returned_count,
        apk_frameworks: apkProbe.frameworks,
        wasm_target_type: wasmProbe.target_type,
        diff_changes_detected: diffRes.summary.total,
        clean_room_verified: mockRes.clean_room_verified,
        parity_pass_rate: parityRes.parity_report?.pass_rate ?? 0
      }
    };

    console.log("\n=== ZREA Reproducible Benchmark Results (Live Measured) ===");
    console.log(JSON.stringify(results, null, 2));
  } finally {
    engine.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
