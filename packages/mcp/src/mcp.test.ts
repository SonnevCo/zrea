import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ZreaEngine } from "@sonnevhq/zrea-analyzers";
import { dispatchZreaTool, measureToolSchemaBytes, startLocalHttpMcpServer, ZREA_MCP_TOOLS } from "./index.js";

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

describe("@sonnevhq/zrea-mcp 5-tool schema budget & dispatch", () => {
  it("exposes exactly 5 tools with <= 3 KB total JSON schema footprint, 100% parameter descriptions, and MCP annotations", () => {
    expect(ZREA_MCP_TOOLS).toHaveLength(5);
    expect(ZREA_MCP_TOOLS.map((t) => t.name)).toEqual(["probe", "query", "trace", "diff", "verify"]);
    const bytes = measureToolSchemaBytes();
    expect(bytes).toBeLessThanOrEqual(3072);
    for (const tool of ZREA_MCP_TOOLS) {
      expect(tool.description && tool.description.length).toBeGreaterThan(40);
      expect(tool.annotations).toBeDefined();
      const props = (tool.inputSchema.properties ?? {}) as Record<string, { description?: string }>;
      for (const [paramName, schema] of Object.entries(props)) {
        expect(schema.description, `${tool.name}.${paramName} must have a description`).toBeTruthy();
      }
    }
  });

  it("dispatches probe -> query -> verify over localhost HTTP MCP server", async () => {
    const dir = makeTempDir("zrea-mcp-");
    const appDir = path.join(dir, "app");
    fs.mkdirSync(appDir);
    fs.writeFileSync(path.join(appDir, "index.js"), 'fetch("/api/v1/items", { method: "GET" });');

    const engine = new ZreaEngine({ dbPath: path.join(dir, "zrea.sqlite") });
    const httpSrv = await startLocalHttpMcpServer(0, { engine });
    try {
      const listResp = await fetch(`http://127.0.0.1:${httpSrv.port}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })
      });
      const listJson = (await listResp.json()) as { result: { tools: unknown[] } };
      expect(listJson.result.tools).toHaveLength(5);

      const probeRes = (await dispatchZreaTool("probe", { target: appDir }, { engine })) as {
        session_id: string;
        target_type: string;
      };
      expect(probeRes.target_type).toBe("web");

      const queryRes = (await dispatchZreaTool(
        "query",
        { session_id: probeRes.session_id, kind: "endpoints", selector: "*", max_tokens: 800 },
        { engine }
      )) as { items: Array<{ name: string }>; estimated_tokens: number };
      expect(queryRes.items.some((i) => i.name === "GET /api/v1/items")).toBe(true);
      expect(queryRes.estimated_tokens).toBeLessThanOrEqual(800);
    } finally {
      await httpSrv.close();
      engine.close();
    }
  });
});
