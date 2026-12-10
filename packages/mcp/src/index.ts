import http from "node:http";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type Tool
} from "@modelcontextprotocol/sdk/types.js";
import {
  callDaemonRpc,
  isDaemonRunning,
  type DiffInput,
  type ProbeInput,
  type QueryInput,
  type TraceInput,
  type VerifyInput
} from "@sonnevhq/zrea-core";
import { ZreaEngine } from "@sonnevhq/zrea-analyzers";
import { runDiff, runVerify } from "@sonnevhq/zrea-sandbox";

/**
 * Exactly 5 lean MCP tools designed to stay strictly <= 3 KB (3072 bytes) total JSON schema overhead.
 */
export const ZREA_MCP_TOOLS: Tool[] = [
  {
    name: "probe",
    description: "Fingerprint target (app/APK/ASAR/binary/URL), detect stack & SDKs, cache index, return session_id.",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string" },
        goal: { type: "string" },
        clean_room: { type: "boolean" }
      },
      required: ["target"]
    }
  },
  {
    name: "query",
    description: "Page token-budgeted indexed artifacts with deterministic cursor & mandatory redaction.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        kind: {
          type: "string",
          enum: [
            "symbols",
            "strings",
            "ast",
            "decompile",
            "call_graph",
            "ipc",
            "endpoints",
            "configs",
            "manifest",
            "sdk_usage"
          ]
        },
        selector: { type: "string" },
        cursor: { type: "string" },
        max_tokens: { type: "integer", minimum: 100, maximum: 4000 },
        clean_room: { type: "boolean" }
      },
      required: ["session_id", "kind", "selector"]
    }
  },
  {
    name: "trace",
    description: "Capture runtime network/IPC events via isolated browser/proxy with local PII/secret redaction.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        mode: { type: "string", enum: ["web_cdp", "electron_ipc", "http_proxy", "frida"] },
        url_or_launch: { type: "string" },
        filter: { type: "string" },
        duration_sec: { type: "integer", minimum: 1, maximum: 60 },
        redact: { type: "boolean" }
      },
      required: ["session_id", "mode"]
    }
  },
  {
    name: "diff",
    description: "Diff two app/bundle/binary versions across endpoints, feature flags, IPC, SDKs, permissions, security, symbols.",
    inputSchema: {
      type: "object",
      properties: {
        target_a: { type: "string" },
        target_b: { type: "string" },
        focus: {
          type: "array",
          items: {
            type: "string",
            enum: ["endpoints", "feature_flags", "ipc", "symbols", "sdks", "permissions", "security"]
          }
        },
        max_tokens: { type: "integer", minimum: 100, maximum: 4000 }
      },
      required: ["target_a", "target_b"]
    }
  },
  {
    name: "verify",
    description: "Export clean-room OpenAPI/Zod spec, generate local stateful mock server, or run differential parity tests.",
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string" },
        mode: { type: "string", enum: ["generate_spec", "generate_mock", "diff_test"] },
        rebuild_cmd: { type: "string" },
        output_dir: { type: "string" }
      },
      required: ["session_id", "mode"]
    }
  }
];

export function measureToolSchemaBytes(): number {
  return Buffer.byteLength(JSON.stringify(ZREA_MCP_TOOLS), "utf8");
}

export interface ZreaToolDispatcherOptions {
  engine?: ZreaEngine;
  useDaemonIfAvailable?: boolean;
}

export async function dispatchZreaTool(
  toolName: string,
  args: Record<string, unknown>,
  options: ZreaToolDispatcherOptions = {}
): Promise<unknown> {
  if (options.useDaemonIfAvailable && !options.engine) {
    const running = await isDaemonRunning();
    if (running) {
      return callDaemonRpc(toolName, args);
    }
  }

  const ownedEngine = !options.engine;
  const engine = options.engine ?? new ZreaEngine();
  try {
    switch (toolName) {
      case "probe":
        return await engine.probe(args as unknown as ProbeInput);
      case "query":
        return await engine.query(args as unknown as QueryInput);
      case "trace":
        return await engine.trace(args as unknown as TraceInput);
      case "diff":
        return await runDiff(engine, args as unknown as DiffInput);
      case "verify":
        return await runVerify(engine, args as unknown as VerifyInput);
      default:
        throw new Error(`Unknown ZREA tool "${toolName}". Valid tools: probe, query, trace, diff, verify.`);
    }
  } finally {
    if (ownedEngine) {
      engine.close();
    }
  }
}

export function createZreaMcpServer(options: ZreaToolDispatcherOptions = {}): Server {
  const server = new Server(
    {
      name: "zrea",
      version: "0.1.0"
    },
    {
      capabilities: {
        tools: {}
      }
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: ZREA_MCP_TOOLS
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const name = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;
    try {
      const result = await dispatchZreaTool(name, args, {
        engine: options.engine,
        useDaemonIfAvailable: options.useDaemonIfAvailable ?? true
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(result, null, 2)
          }
        ]
      };
    } catch (err) {
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: JSON.stringify({ error: err instanceof Error ? err.message : String(err) })
          }
        ]
      };
    }
  });

  return server;
}

export async function startStdioMcpServer(options: ZreaToolDispatcherOptions = {}): Promise<void> {
  const engine = options.engine ?? new ZreaEngine();
  const server = createZreaMcpServer({ ...options, engine });
  const transport = new StdioServerTransport();
  await server.connect(transport);

  const cleanup = () => {
    engine.close();
  };
  process.once("SIGINT", cleanup);
  process.once("SIGTERM", cleanup);
}

/**
 * Optional localhost-only JSON-RPC HTTP endpoint (127.0.0.1) for clients using HTTP MCP transport.
 */
export async function startLocalHttpMcpServer(
  port = 47922,
  options: ZreaToolDispatcherOptions = {}
): Promise<{ server: http.Server; port: number; close: () => Promise<void> }> {
  const engine = options.engine ?? new ZreaEngine();

  const server = http.createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, server: "zrea-mcp", tools: ZREA_MCP_TOOLS.length, schema_bytes: measureToolSchemaBytes() }));
      return;
    }
    if (req.method !== "POST" || (req.url !== "/mcp" && req.url !== "/")) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
      return;
    }

    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    try {
      const rpc = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        jsonrpc?: string;
        id?: string | number | null;
        method?: string;
        params?: Record<string, unknown>;
      };

      if (rpc.method === "tools/list") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id ?? null, result: { tools: ZREA_MCP_TOOLS } }));
        return;
      }

      if (rpc.method === "tools/call") {
        const name = String(rpc.params?.name ?? "");
        const args = (rpc.params?.arguments ?? {}) as Record<string, unknown>;
        const result = await dispatchZreaTool(name, args, { engine, useDaemonIfAvailable: false });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id ?? null,
            result: { content: [{ type: "text", text: JSON.stringify(result) }] }
          })
        );
        return;
      }

      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32601, message: "Method not supported" } }));
    } catch (err) {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32000, message: err instanceof Error ? err.message : String(err) }
        })
      );
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;

  return {
    server,
    port: actualPort,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (!options.engine) engine.close();
    }
  };
}
