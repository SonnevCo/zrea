import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import type { DiffTestCaseResult } from "@sonnevhq/zrea-core";
import type { TestVector } from "./schema-inferrer.js";

function findFreeLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function validateJsonShape(actual: unknown, expectedSchema: Record<string, unknown>, prefix = "$"): string[] {
  const diffs: string[] = [];
  const expectedType = expectedSchema.type;

  if (expectedType === "null") {
    if (actual !== null) diffs.push(`${prefix}: expected null, got ${typeof actual}`);
    return diffs;
  }
  if (expectedType === "array") {
    if (!Array.isArray(actual)) {
      diffs.push(`${prefix}: expected array, got ${typeof actual}`);
      return diffs;
    }
    const itemSchema = expectedSchema.items as Record<string, unknown> | undefined;
    if (itemSchema && actual.length > 0) {
      diffs.push(...validateJsonShape(actual[0], itemSchema, `${prefix}[0]`));
    }
    return diffs;
  }
  if (expectedType === "object") {
    if (actual === null || typeof actual !== "object" || Array.isArray(actual)) {
      diffs.push(`${prefix}: expected object, got ${actual === null ? "null" : Array.isArray(actual) ? "array" : typeof actual}`);
      return diffs;
    }
    const rec = actual as Record<string, unknown>;
    const required = (expectedSchema.required as string[] | undefined) ?? [];
    const props = (expectedSchema.properties as Record<string, Record<string, unknown>> | undefined) ?? {};
    for (const reqKey of required) {
      if (!(reqKey in rec)) {
        diffs.push(`${prefix}.${reqKey}: missing required property`);
      } else if (props[reqKey]) {
        diffs.push(...validateJsonShape(rec[reqKey], props[reqKey]!, `${prefix}.${reqKey}`));
      }
    }
    return diffs;
  }
  if (expectedType === "integer") {
    if (typeof actual !== "number" || !Number.isInteger(actual)) {
      diffs.push(`${prefix}: expected integer, got ${typeof actual}`);
    }
    return diffs;
  }
  if (typeof expectedType === "string" && typeof actual !== expectedType) {
    diffs.push(`${prefix}: expected ${expectedType}, got ${typeof actual}`);
  }
  return diffs;
}

function parseCommandArgs(commandLine: string): { command: string; args: string[] } {
  const tokens: string[] = [];
  let current = "";
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current) tokens.push(current);
  const [command, ...args] = tokens;
  if (!command) throw new Error("Empty rebuild_cmd provided.");
  return { command, args };
}

async function waitForPortReady(baseUrl: string, timeoutMs = 8000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${baseUrl}/__zrea/health`).catch(() => fetch(baseUrl));
      if (resp) return;
    } catch {
      // retry until ready
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Rebuilt server did not become reachable at ${baseUrl} within ${timeoutMs}ms.`);
}

export async function executeDifferentialTests(
  vectors: TestVector[],
  rebuildCmd: string,
  reportOutputDir?: string
): Promise<{
  total: number;
  passed: number;
  failed: number;
  pass_rate: number;
  cases: DiffTestCaseResult[];
  reportFile?: string;
}> {
  let baseUrl: string;
  let child: ChildProcess | null = null;

  if (/^https?:\/\//i.test(rebuildCmd.trim())) {
    baseUrl = rebuildCmd.trim().replace(/\/+$/, "");
  } else {
    const port = await findFreeLoopbackPort();
    baseUrl = `http://127.0.0.1:${port}`;
    const { command, args } = parseCommandArgs(rebuildCmd);
    child = spawn(command, args, {
      env: { ...process.env, PORT: String(port), HOST: "127.0.0.1" },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true
    });
    await waitForPortReady(baseUrl, 8000);
  }

  const cases: DiffTestCaseResult[] = [];
  try {
    for (const vec of vectors) {
      const started = Date.now();
      const targetUrl = `${baseUrl}${vec.path.startsWith("/") ? vec.path : `/${vec.path}`}`;
      const diffs: string[] = [];
      let actualStatus: number | undefined;

      try {
        const resp = await fetch(targetUrl, {
          method: vec.method,
          headers: vec.request_body !== undefined ? { "content-type": "application/json" } : undefined,
          body: vec.request_body !== undefined ? JSON.stringify(vec.request_body) : undefined
        });
        actualStatus = resp.status;
        if (actualStatus !== vec.expected_status) {
          diffs.push(`status mismatch: expected ${vec.expected_status}, got ${actualStatus}`);
        }
        const rawText = await resp.text();
        let parsedBody: unknown;
        try {
          parsedBody = JSON.parse(rawText);
        } catch {
          diffs.push(`response body is not valid JSON: ${rawText.slice(0, 120)}`);
        }
        if (parsedBody !== undefined) {
          diffs.push(...validateJsonShape(parsedBody, vec.expected_body_shape));
        }
      } catch (err) {
        diffs.push(`request failed: ${err instanceof Error ? err.message : String(err)}`);
      }

      cases.push({
        id: vec.id,
        name: vec.name,
        method: vec.method,
        path: vec.path,
        passed: diffs.length === 0,
        expected_status: vec.expected_status,
        actual_status: actualStatus,
        differences: diffs,
        latency_ms: Date.now() - started
      });
    }
  } finally {
    if (child && !child.killed) {
      child.kill();
    }
  }

  const passed = cases.filter((c) => c.passed).length;
  const failed = cases.length - passed;
  const passRate = cases.length === 0 ? 1 : Math.round((passed / cases.length) * 10000) / 100;

  let reportFile: string | undefined;
  if (reportOutputDir) {
    fs.mkdirSync(reportOutputDir, { recursive: true });
    reportFile = path.join(reportOutputDir, "parity-report.json");
    fs.writeFileSync(
      reportFile,
      JSON.stringify({ total: cases.length, passed, failed, pass_rate: passRate, cases }, null, 2) + "\n",
      "utf8"
    );
  }

  return {
    total: cases.length,
    passed,
    failed,
    pass_rate: passRate,
    cases,
    reportFile
  };
}
