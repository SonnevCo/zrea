import type { ArtifactRecord, SessionRecord, TraceEventRecord } from "@sonnevhq/zrea-core";

export interface InferredEndpoint {
  method: string;
  path: string;
  protocol: "rest" | "graphql" | "trpc" | "websocket";
  operationId: string;
  summary: string;
  requestSchema: Record<string, unknown>;
  responseSchema: Record<string, unknown>;
  sampleRequest?: unknown;
  sampleResponse: unknown;
  expectedStatus: number;
}

export interface TestVector {
  id: string;
  name: string;
  method: string;
  path: string;
  request_body?: unknown;
  expected_status: number;
  expected_body_shape: Record<string, unknown>;
  expected_sample?: unknown;
}

export interface InferredSchemasBundle {
  endpoints: InferredEndpoint[];
  openApiSpec: Record<string, unknown>;
  zodSource: string;
  testVectors: TestVector[];
}

export function inferJsonSchema(sample: unknown): Record<string, unknown> {
  if (sample === null) return { type: "null" };
  if (Array.isArray(sample)) {
    return {
      type: "array",
      items: sample.length > 0 ? inferJsonSchema(sample[0]) : { type: "object" }
    };
  }
  switch (typeof sample) {
    case "string":
      return { type: "string" };
    case "number":
      return { type: Number.isInteger(sample) ? "integer" : "number" };
    case "boolean":
      return { type: "boolean" };
    case "object": {
      const props: Record<string, unknown> = {};
      const required: string[] = [];
      for (const [k, v] of Object.entries(sample as Record<string, unknown>)) {
        props[k] = inferJsonSchema(v);
        required.push(k);
      }
      return {
        type: "object",
        properties: props,
        ...(required.length > 0 ? { required } : {})
      };
    }
    default:
      return { type: "string" };
  }
}

export function jsonSchemaToZod(schema: Record<string, unknown>): string {
  const t = schema.type;
  if (t === "string") return "z.string()";
  if (t === "integer") return "z.number().int()";
  if (t === "number") return "z.number()";
  if (t === "boolean") return "z.boolean()";
  if (t === "null") return "z.null()";
  if (t === "array") {
    const items = (schema.items as Record<string, unknown> | undefined) ?? { type: "unknown" };
    return `z.array(${jsonSchemaToZod(items)})`;
  }
  if (t === "object") {
    const props = (schema.properties as Record<string, Record<string, unknown>> | undefined) ?? {};
    const entries = Object.entries(props);
    if (entries.length === 0) return "z.record(z.unknown())";
    const fields = entries.map(([k, v]) => `  ${JSON.stringify(k)}: ${jsonSchemaToZod(v)}`).join(",\n");
    return `z.object({\n${fields}\n})`;
  }
  return "z.unknown()";
}

function normalizePathFromTarget(raw: string): string {
  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      return u.pathname || "/";
    } catch {
      return "/";
    }
  }
  if (raw.startsWith("ws://") || raw.startsWith("wss://")) {
    try {
      const u = new URL(raw);
      return u.pathname || "/ws";
    } catch {
      return "/ws";
    }
  }
  const clean = raw.split("?")[0] ?? "/";
  return clean.startsWith("/") ? clean : `/${clean}`;
}

function toOperationId(method: string, routePath: string): string {
  const slug = routePath
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 48);
  return `${method.toLowerCase()}_${slug || "root"}`;
}

function defaultSampleForRoute(method: string, routePath: string): { status: number; req?: unknown; res: unknown } {
  const resource =
    routePath
      .split("/")
      .filter((seg) => seg && !seg.startsWith(":") && !seg.startsWith("{") && !/^v\d+$/i.test(seg) && seg !== "api")
      .pop() ?? "items";

  if (method === "POST") {
    return {
      status: 201,
      req: { name: `sample_${resource}`, enabled: true },
      res: { id: "item_1", name: `sample_${resource}`, enabled: true, created: true }
    };
  }
  if (method === "PUT" || method === "PATCH") {
    return {
      status: 200,
      req: { name: `updated_${resource}`, enabled: true },
      res: { id: "item_1", name: `updated_${resource}`, enabled: true, updated: true }
    };
  }
  if (method === "DELETE") {
    return {
      status: 200,
      res: { deleted: true, resource }
    };
  }
  return {
    status: 200,
    res: { ok: true, resource, items: [{ id: "item_1", name: `default_${resource}` }] }
  };
}

export function inferApiSchemas(
  session: SessionRecord,
  artifacts: ArtifactRecord[],
  traces: TraceEventRecord[]
): InferredSchemasBundle {
  const endpointMap = new Map<string, InferredEndpoint>();

  // 1. Seed from observed runtime traces (highest fidelity: includes real redacted status & JSON bodies)
  for (const ev of traces) {
    if (ev.protocol !== "http") continue;
    const method = (ev.method ?? "GET").toUpperCase();
    const routePath = normalizePathFromTarget(ev.target);
    const key = `${method} ${routePath}`;
    const sampleRes = ev.response_body ?? defaultSampleForRoute(method, routePath).res;
    const sampleReq = ev.request_body;
    endpointMap.set(key, {
      method,
      path: routePath,
      protocol: "rest",
      operationId: toOperationId(method, routePath),
      summary: `Observed ${method} ${routePath}`,
      requestSchema: sampleReq !== undefined ? inferJsonSchema(sampleReq) : { type: "object", properties: {} },
      responseSchema: inferJsonSchema(sampleRes),
      sampleRequest: sampleReq,
      sampleResponse: sampleRes,
      expectedStatus: ev.status ?? 200
    });
  }

  // 2. Supplement with statically discovered endpoints
  for (const art of artifacts.filter((a) => a.kind === "endpoints")) {
    const protocol = (art.metadata?.protocol as InferredEndpoint["protocol"] | undefined) ?? "rest";
    if (protocol === "websocket") continue;
    const rawMethod = String(art.metadata?.method ?? art.name.split(" ")[0] ?? "GET").toUpperCase();
    const method = ["GET", "POST", "PUT", "PATCH", "DELETE"].includes(rawMethod) ? rawMethod : "GET";
    const rawPath = String(art.metadata?.path ?? art.name.split(" ").slice(1).join(" ") ?? "/");
    const routePath = normalizePathFromTarget(rawPath);
    const key = `${method} ${routePath}`;
    if (endpointMap.has(key)) continue;

    const defaults = defaultSampleForRoute(method, routePath);
    endpointMap.set(key, {
      method,
      path: routePath,
      protocol,
      operationId: toOperationId(method, routePath),
      summary: art.summary,
      requestSchema: defaults.req !== undefined ? inferJsonSchema(defaults.req) : { type: "object", properties: {} },
      responseSchema: inferJsonSchema(defaults.res),
      sampleRequest: defaults.req,
      sampleResponse: defaults.res,
      expectedStatus: defaults.status
    });
  }

  // Ensure at least a health contract exists if target had no HTTP routes (e.g., native/IPC-only app)
  if (endpointMap.size === 0) {
    endpointMap.set("GET /api/health", {
      method: "GET",
      path: "/api/health",
      protocol: "rest",
      operationId: "get_api_health",
      summary: "Synthetic clean-room service health endpoint",
      requestSchema: { type: "object", properties: {} },
      responseSchema: { type: "object", properties: { ok: { type: "boolean" }, target_type: { type: "string" } }, required: ["ok", "target_type"] },
      sampleResponse: { ok: true, target_type: session.target_type },
      expectedStatus: 200
    });
  }

  const endpoints = Array.from(endpointMap.values()).sort((a, b) => `${a.path}:${a.method}`.localeCompare(`${b.path}:${b.method}`));

  // Build OpenAPI 3.1.0 Spec
  const pathsObj: Record<string, Record<string, unknown>> = {};
  for (const ep of endpoints) {
    const lowerMethod = ep.method.toLowerCase();
    if (!pathsObj[ep.path]) pathsObj[ep.path] = {};
    const op: Record<string, unknown> = {
      operationId: ep.operationId,
      summary: ep.summary,
      responses: {
        [String(ep.expectedStatus)]: {
          description: "Inferred behavioral response",
          content: {
            "application/json": {
              schema: ep.responseSchema
            }
          }
        }
      }
    };
    if (["post", "put", "patch"].includes(lowerMethod)) {
      op.requestBody = {
        required: false,
        content: {
          "application/json": {
            schema: ep.requestSchema
          }
        }
      };
    }
    pathsObj[ep.path]![lowerMethod] = op;
  }

  const openApiSpec = {
    openapi: "3.1.0",
    info: {
      title: `ZREA Clean-Room Behavioral Spec (${session.session_id})`,
      version: "0.1.0",
      description: `Automatically inferred behavioral API specification for target_type=${session.target_type}. Zero verbatim proprietary source included.`
    },
    servers: [{ url: "http://127.0.0.1:4000", description: "Local mock/clean-room sandbox" }],
    paths: pathsObj
  };

  // Build Zod TypeScript schema definitions
  const zodLines: string[] = [
    "// Auto-generated by ZREA (@sonnevhq/zrea-sandbox) â€” Clean-room behavioral schemas",
    'import { z } from "zod";',
    ""
  ];
  for (const ep of endpoints) {
    const pascal = ep.operationId
      .split("_")
      .map((s) => (s ? s[0]!.toUpperCase() + s.slice(1) : ""))
      .join("");
    if (["POST", "PUT", "PATCH"].includes(ep.method)) {
      zodLines.push(`export const ${pascal}RequestSchema = ${jsonSchemaToZod(ep.requestSchema)};`);
    }
    zodLines.push(`export const ${pascal}ResponseSchema = ${jsonSchemaToZod(ep.responseSchema)};`);
    zodLines.push("");
  }

  // Build deterministic I/O test vectors
  const testVectors: TestVector[] = endpoints.map((ep, idx) => ({
    id: `vec_${idx + 1}`,
    name: `${ep.method} ${ep.path}`,
    method: ep.method,
    path: ep.path,
    request_body: ep.sampleRequest,
    expected_status: ep.expectedStatus,
    expected_body_shape: ep.responseSchema,
    expected_sample: ep.sampleResponse
  }));

  return {
    endpoints,
    openApiSpec,
    zodSource: zodLines.join("\n"),
    testVectors
  };
}
