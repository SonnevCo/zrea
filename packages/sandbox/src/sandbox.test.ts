import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ZreaEngine } from "@sonnevhq/zrea-analyzers";
import { runDiff, runVerify } from "./index.js";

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

describe("@sonnevhq/zrea-sandbox diff, clean-room spec, mock server & differential parity", () => {
  it("computes cross-version behavioral diff across endpoints, feature flags, and SDKs", async () => {
    const dir = makeTempDir("zrea-diff-");
    const v1 = path.join(dir, "v1");
    const v2 = path.join(dir, "v2");
    fs.mkdirSync(v1);
    fs.mkdirSync(v2);

    fs.writeFileSync(
      path.join(v1, "bundle.js"),
      `
        const FEATURE_FLAGS = { dark_mode: true, legacy_export: true };
        fetch("/api/v1/tasks", { method: "GET" });
        fetch("/api/v1/legacy", { method: "DELETE" });
        mixpanel.track("boot");
      `
    );

    fs.writeFileSync(
      path.join(v2, "bundle.js"),
      `
        const FEATURE_FLAGS = { dark_mode: true, ai_agents_beta: true };
        fetch("/api/v1/tasks", { method: "GET" });
        fetch("/api/v2/agents/run", { method: "POST" });
        posthog.capture("boot");
      `
    );

    const engine = new ZreaEngine({ dbPath: path.join(dir, "zrea.sqlite") });
    try {
      const diff = await runDiff(engine, {
        target_a: v1,
        target_b: v2,
        focus: ["endpoints", "feature_flags", "sdks"],
        max_tokens: 1500
      });

      expect(diff.summary.added).toBeGreaterThanOrEqual(3);
      expect(diff.summary.removed).toBeGreaterThanOrEqual(3);

      const addedKeys = diff.changes.filter((c) => c.change === "added").map((c) => c.key);
      const removedKeys = diff.changes.filter((c) => c.change === "removed").map((c) => c.key);

      expect(addedKeys).toContain("POST /api/v2/agents/run");
      expect(addedKeys).toContain("ai_agents_beta");
      expect(addedKeys).toContain("PostHog");

      expect(removedKeys).toContain("DELETE /api/v1/legacy");
      expect(removedKeys).toContain("legacy_export");
      expect(removedKeys).toContain("Mixpanel");
    } finally {
      engine.close();
    }
  });

  it("generates clean-room spec, runnable stateful mock server, and passes 100% differential parity", async () => {
    const dir = makeTempDir("zrea-verify-");
    const appDir = path.join(dir, "app");
    const outDir = path.join(dir, "out");
    fs.mkdirSync(appDir);

    fs.writeFileSync(
      path.join(appDir, "client.js"),
      `
        function proprietarySecretImpl() { return 12345; }
        fetch("/api/v1/notes", { method: "GET" });
        fetch("/api/v1/notes", { method: "POST" });
      `
    );

    const engine = new ZreaEngine({ dbPath: path.join(dir, "zrea.sqlite") });
    try {
      const probed = await engine.probe({ target: appDir, clean_room: true });

      const mockRes = await runVerify(engine, {
        session_id: probed.session_id,
        mode: "generate_mock",
        output_dir: outDir
      });
      expect(mockRes.clean_room_verified).toBe(true);
      const specText = fs.readFileSync(path.join(outDir, "spec.md"), "utf8");
      expect(specText).not.toContain("proprietarySecretImpl");
      expect(fs.existsSync(path.join(outDir, "openapi.json"))).toBe(true);
      expect(fs.existsSync(path.join(outDir, "schemas.ts"))).toBe(true);
      expect(fs.existsSync(path.join(outDir, "server.mjs"))).toBe(true);

      // Spawn the generated stateful mock server and run diff_test against it!
      const serverScript = path.join(outDir, "server.mjs");
      const parity = await runVerify(engine, {
        session_id: probed.session_id,
        mode: "diff_test",
        rebuild_cmd: `"${process.execPath}" "${serverScript}"`,
        output_dir: outDir
      });
      expect(parity.parity_report).toBeDefined();
      expect(parity.parity_report!.total).toBeGreaterThanOrEqual(2);
      expect(parity.parity_report!.failed).toBe(0);
      expect(parity.parity_report!.pass_rate).toBe(100);

      // Verify diff_test accurately flags mismatches against a broken rebuild
      const brokenServer = http.createServer((_req, res) => {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ wrong: true }));
      });
      await new Promise<void>((resolve) => brokenServer.listen(0, "127.0.0.1", resolve));
      const port = (brokenServer.address() as { port: number }).port;
      try {
        const failedParity = await runVerify(engine, {
          session_id: probed.session_id,
          mode: "diff_test",
          rebuild_cmd: `http://127.0.0.1:${port}`,
          output_dir: outDir
        });
        expect(failedParity.parity_report!.failed).toBeGreaterThan(0);
        expect(failedParity.parity_report!.pass_rate).toBeLessThan(100);
      } finally {
        brokenServer.close();
      }
    } finally {
      engine.close();
    }
  });
});
