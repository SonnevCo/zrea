import http from "node:http";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
  type Prompt,
  type Resource,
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
    description: "Fingerprint target, detect stack/SDKs, cache in SQLite, return session_id for query/trace/verify. Read-only; diff compares versions.",
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", description: "Path/URL" },
        goal: { type: "string", description: "Focus" },
        clean_room: { type: "boolean", description: "Specs only" }
      },
      required: ["target"]
    }
  },
  {
    name: "query",
    description: "Page probe session_id artifacts via cursor with max_tokens cap & redaction. Static only; use trace for live runs.",
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Probe ID" },
        kind: {
          type: "string",
          description: "Category",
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
        selector: { type: "string", description: "Regex/*" },
        cursor: { type: "string", description: "Page key" },
        max_tokens: { type: "integer", minimum: 100, maximum: 4000, description: "Def 1500" },
        clean_room: { type: "boolean", description: "Specs only" }
      },
      required: ["session_id", "kind", "selector"]
    }
  },
  {
    name: "trace",
    description: "Capture live HTTP/WS/IPC for probe session_id in isolated profile with redaction. Use when static query misses.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Probe ID" },
        mode: { type: "string", description: "Driver", enum: ["web_cdp", "electron_ipc", "http_proxy", "frida"] },
        url_or_launch: { type: "string", description: "URL/cmd" },
        filter: { type: "string", description: "Host/IPC" },
        duration_sec: { type: "integer", minimum: 1, maximum: 60, description: "Window" },
        redact: { type: "boolean", description: "Def true" }
      },
      required: ["session_id", "mode"]
    }
  },
  {
    name: "diff",
    description: "Diff two versions or session_ids into a budgeted changelog. Standalone; use verify to test a rebuild.",
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: "object",
      properties: {
        target_a: { type: "string", description: "Baseline" },
        target_b: { type: "string", description: "New ver" },
        focus: {
          type: "array",
          description: "Dims",
          items: {
            type: "string",
            enum: ["endpoints", "feature_flags", "ipc", "symbols", "sdks", "permissions", "security"]
          }
        },
        max_tokens: { type: "integer", minimum: 100, maximum: 4000, description: "Def 1500" }
      },
      required: ["target_a", "target_b"]
    }
  },
  {
    name: "verify",
    description: "Emit OpenAPI/Zod spec, 127.0.0.1 mock, or diff_test vs rebuild_cmd for session_id. Writes output_dir; returns parity.",
    annotations: { destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        session_id: { type: "string", description: "Probe ID" },
        mode: { type: "string", description: "Action", enum: ["generate_spec", "generate_mock", "diff_test"] },
        rebuild_cmd: { type: "string", description: "URL/cmd" },
        output_dir: { type: "string", description: "Save dir" }
      },
      required: ["session_id", "mode"]
    }
  }
];

export const ZREA_MCP_PROMPTS: Prompt[] = [
  {
    name: "probe_and_audit",
    description: "Fingerprint a target app/binary/bundle with ZREA and map endpoints, IPC channels, and SDK usage under a strict token budget.",
    arguments: [
      { name: "target", description: "Local file/directory path, .asar, APK, binary, or URL", required: true },
      { name: "goal", description: "Optional focus such as auth flow, IPC handlers, or feature flags", required: false }
    ]
  },
  {
    name: "clean_room_rebuild",
    description: "Run a two-stage clean-room workflow: extract abstract OpenAPI 3.1/Zod contracts (zero verbatim code) and verify differential parity.",
    arguments: [
      { name: "target", description: "Target application or bundle to analyze cleanly", required: true },
      { name: "rebuild_cmd", description: "Optional local server URL or command to verify against recorded vectors", required: false }
    ]
  }
];

export const ZREA_MCP_RESOURCES: Resource[] = [
  {
    uri: "zrea://supported-targets",
    name: "Supported Reverse-Engineering Targets",
    description: "Target types, built-in static analyzers, and optional lazy external bridges supported by ZREA.",
    mimeType: "application/json"
  },
  {
    uri: "zrea://architecture",
    name: "ZREA 4-Tier Zero-Bloat Architecture",
    description: "Protocol budget guarantees, local SQLite cache behavior, mandatory PII/secret redaction, and clean-room boundaries.",
    mimeType: "application/json"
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
      version: "0.1.3"
    },
    {
      capabilities: {
        tools: {},
        prompts: {},
        resources: {}
      },
      instructions:
        `ZREA by SONNEV — 5-tool zero-bloat reverse-engineering MCP server (${measureToolSchemaBytes().toLocaleString("en-US")} B annotated tool schema, <= 3 KB). Always start with probe(target) to fingerprint and cache in local SQLite, then use token-budgeted query(session_id, kind, selector) with mandatory local secret/PII redaction, trace() for live runtime capture, diff(target_a, target_b) for behavioral changelogs, and verify(session_id, mode) for clean-room OpenAPI/Zod specs and differential parity testing.`
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: ZREA_MCP_TOOLS
  }));

  server.setRequestHandler(ListPromptsRequestSchema, async () => ({
    prompts: ZREA_MCP_PROMPTS
  }));

  server.setRequestHandler(GetPromptRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    const target = String(args?.target ?? "./app.asar");
    if (name === "probe_and_audit") {
      const goal = args?.goal ? ` focusing on ${String(args.goal)}` : "";
      return {
        description: "ZREA progressive fingerprint and budgeted audit workflow",
        messages: [
          {
            role: "user",
            content: {
              type: "text",
              text: `Use ZREA to analyze "${target}"${goal}: 1) Call probe(target="${target}") once to index into local SQLite. 2) Call query() with max_tokens<=1500 for endpoints, ipc, and sdk_usage. 3) Tag every finding as [seen], [inferred], or [unknown]. Never dump raw minified bundles into context.`
            }
          }
        ]
      };
    }
    if (name === "clean_room_rebuild") {
      const rebuild = args?.rebuild_cmd ? ` and verify parity against "${String(args.rebuild_cmd)}"` : "";
      return {
        description: "Two-stage clean-room specification and parity verification",
        messages: [
          {
            role: "user",
            content: {
              type: "text",
              text: `Run ZREA in strict clean-room mode on "${target}": 1) Call probe(target="${target}", clean_room=true). 2) Export abstract contracts via verify(session_id, mode="generate_spec") and stateful mock via mode="generate_mock" (zero verbatim proprietary source). 3) Run verify(session_id, mode="diff_test")${rebuild} to confirm behavioral parity.`
            }
          }
        ]
      };
    }
    throw new Error(`Unknown ZREA prompt "${name}".`);
  });

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: ZREA_MCP_RESOURCES
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const uri = request.params.uri;
    if (uri === "zrea://supported-targets") {
      return {
        contents: [
          {
            uri,
            mimeType: "application/json",
            text: JSON.stringify(
              {
                built_in_zero_dependency: [
                  "web (Next.js, Vite, Webpack, REST/GraphQL/tRPC/WS)",
                  "chrome_extension (Manifest V2/V3)",
                  "electron (.asar IPC Main<->Preload<->Renderer mapper)",
                  "tauri",
                  "android_apk (manifest, permissions, Hermes/Flutter/Capacitor/JNI)",
                  "dotnet & unity_il2cpp metadata",
                  "native_pe, native_elf, native_macho, wasm",
                  "firmware & pcap"
                ],
                optional_lazy_bridges: ["playwright", "ripgrep", "jadx", "apktool", "ilspycmd", "Il2CppDumper", "rizin", "ghidra", "binwalk", "tshark", "mitmproxy", "frida"]
              },
              null,
              2
            )
          }
        ]
      };
    }
    if (uri === "zrea://architecture") {
      return {
        contents: [
          {
            uri,
            mimeType: "application/json",
            text: JSON.stringify(
              {
                organization: "SONNEV",
                license: "MIT",
                homepage: "https://zrea.sonnev.com",
                repository: "https://github.com/SonnevCo/zrea",
                mcp_tool_count: ZREA_MCP_TOOLS.length,
                mcp_tool_schema_bytes: measureToolSchemaBytes(),
                cache_backend: "node:sqlite (127.0.0.1 shared daemon + embedded fallback)",
                local_redaction_default: true,
                clean_room_mode: "Two-stage abstract OpenAPI 3.1 / Zod + differential parity verifier"
              },
              null,
              2
            )
          }
        ]
      };
    }
    throw new Error(`Unknown ZREA resource "${uri}".`);
  });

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
