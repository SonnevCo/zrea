import fs from "node:fs";
import path from "node:path";
import type { ArtifactRecord, SessionRecord, TraceEventRecord } from "@sonnevhq/zrea-core";
import { exportCleanRoomSpec } from "./clean-room.js";

export interface MockGenerationResult {
  generatedFiles: string[];
  serverFile: string;
  cleanRoomVerified: boolean;
}

/**
 * Generates a standalone, zero-dependency, stateful local mock / RL sandbox server
 * bound strictly to 127.0.0.1, plus OpenAPI 3.1, Zod schemas, and I/O vectors.
 */
export function generateStatefulMockServer(
  session: SessionRecord,
  artifacts: ArtifactRecord[],
  traces: TraceEventRecord[],
  outputDir: string
): MockGenerationResult {
  const specResult = exportCleanRoomSpec(session, artifacts, traces, outputDir);
  const endpointsJson = JSON.stringify(specResult.schemas.endpoints, null, 2);

  const serverCode = `#!/usr/bin/env node
// Auto-generated stateful local mock / RL practice server by ZREA (@sonnevhq/zrea-sandbox)
// Strictly binds to 127.0.0.1 loopback only.
import http from "node:http";

const PORT = Number(process.env.PORT ?? 4000);
const HOST = "127.0.0.1";

const ENDPOINTS = ${endpointsJson};

function createInitialState() {
  const collections = new Map();
  for (const ep of ENDPOINTS) {
    const key = ep.path;
    if (!collections.has(key)) {
      collections.set(key, [{ id: "item_1", name: "seed_item", route: key }]);
    }
  }
  return { collections, nextId: 2, requestLog: [] };
}

let state = createInitialState();

function readJsonBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve(undefined);
      try {
        resolve(JSON.parse(raw));
      } catch {
        resolve({ raw });
      }
    });
  });
}

function sendJson(res, status, payload) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(payload));
}

const server = http.createServer(async (req, res) => {
  const method = (req.method || "GET").toUpperCase();
  const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
  const pathname = parsedUrl.pathname;

  if (pathname === "/__zrea/health") {
    return sendJson(res, 200, { ok: true, host: HOST, endpoints: ENDPOINTS.length });
  }
  if (pathname === "/__zrea/reset" && method === "POST") {
    state = createInitialState();
    return sendJson(res, 200, { ok: true, reset: true });
  }
  if (pathname === "/__zrea/history") {
    return sendJson(res, 200, { count: state.requestLog.length, events: state.requestLog });
  }

  const body = ["POST", "PUT", "PATCH"].includes(method) ? await readJsonBody(req) : undefined;
  state.requestLog.push({ method, pathname, timestamp: new Date().toISOString() });

  const matched = ENDPOINTS.find((ep) => ep.method === method && ep.path === pathname);
  if (!matched) {
    return sendJson(res, 404, { error: "Route not found in ZREA mock", method, pathname });
  }

  if (method === "POST" && body && typeof body === "object") {
    const items = state.collections.get(pathname) || [];
    const created = { ...matched.sampleResponse, ...body, id: "item_" + (state.nextId++) };
    items.push(created);
    state.collections.set(pathname, items);
    return sendJson(res, matched.expectedStatus, created);
  }

  if (method === "PUT" || method === "PATCH") {
    const updated = { ...matched.sampleResponse, ...(body && typeof body === "object" ? body : {}), updated: true };
    return sendJson(res, matched.expectedStatus, updated);
  }

  if (method === "DELETE") {
    return sendJson(res, matched.expectedStatus, matched.sampleResponse);
  }

  return sendJson(res, matched.expectedStatus, matched.sampleResponse);
});

server.listen(PORT, HOST, () => {
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : PORT;
  console.log(\`ZREA_MOCK_READY http://\${HOST}:\${actualPort}\`);
});
`;

  const serverFile = path.join(outputDir, "server.mjs");
  fs.writeFileSync(serverFile, serverCode, "utf8");

  return {
    generatedFiles: [...specResult.generatedFiles, serverFile],
    serverFile,
    cleanRoomVerified: specResult.cleanRoomVerified
  };
}
