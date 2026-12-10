import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { getZreaHomeDir, loadScopeConfig } from "./scope.js";

export interface DaemonStateFile {
  pid: number;
  host: "127.0.0.1";
  port: number;
  token: string;
  startedAt: string;
}

export type DaemonRpcHandler = (method: string, params: Record<string, unknown>) => Promise<unknown>;

export function getDaemonStatePath(): string {
  return path.join(getZreaHomeDir(), "daemon.json");
}

export function readDaemonState(): DaemonStateFile | null {
  const filePath = getDaemonStatePath();
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as DaemonStateFile;
  } catch {
    return null;
  }
}

export class LocalDaemonServer {
  private server: http.Server | null = null;
  private state: DaemonStateFile | null = null;

  constructor(private readonly handler: DaemonRpcHandler) {}

  public async start(requestedPort?: number): Promise<DaemonStateFile> {
    const config = loadScopeConfig();
    const port = requestedPort ?? config.daemonPort ?? 47921;
    const token = crypto.randomBytes(24).toString("hex");

    const server = http.createServer(async (req, res) => {
      try {
        if (req.method === "GET" && req.url === "/health") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: true, pid: process.pid, host: "127.0.0.1", port: this.state?.port }));
          return;
        }

        if (req.method !== "POST" || req.url !== "/rpc") {
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Not found" }));
          return;
        }

        const authHeader = req.headers["x-zrea-token"];
        if (authHeader !== token) {
          res.writeHead(401, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Unauthorized" }));
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        for await (const chunk of req) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          total += buf.length;
          if (total > 2 * 1024 * 1024) {
            res.writeHead(413, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "Payload too large" }));
            return;
          }
          chunks.push(buf);
        }

        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          method?: string;
          params?: Record<string, unknown>;
        };
        if (!body.method || typeof body.method !== "string") {
          res.writeHead(400, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Missing RPC method" }));
          return;
        }

        if (body.method === "shutdown") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ result: { stopping: true } }));
          setImmediate(() => {
            void this.stop();
          });
          return;
        }

        const result = await this.handler(body.method, body.params ?? {});
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ result }));
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: message }));
      }
    });

    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      // Strictly bind to 127.0.0.1 loopback only
      server.listen(port, "127.0.0.1", () => resolve());
    });

    const address = server.address();
    const actualPort = typeof address === "object" && address ? address.port : port;
    this.server = server;
    this.state = {
      pid: process.pid,
      host: "127.0.0.1",
      port: actualPort,
      token,
      startedAt: new Date().toISOString()
    };

    const statePath = getDaemonStatePath();
    fs.mkdirSync(path.dirname(statePath), { recursive: true });
    fs.writeFileSync(statePath, JSON.stringify(this.state, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });

    return this.state;
  }

  public async stop(): Promise<void> {
    if (this.server) {
      await new Promise<void>((resolve) => {
        this.server?.close(() => resolve());
      });
      this.server = null;
    }
    const statePath = getDaemonStatePath();
    if (fs.existsSync(statePath)) {
      try {
        const existing = readDaemonState();
        if (!existing || existing.pid === process.pid) {
          fs.unlinkSync(statePath);
        }
      } catch {
        // ignore cleanup race on Windows
      }
    }
    this.state = null;
  }
}

export async function isDaemonRunning(): Promise<DaemonStateFile | null> {
  const state = readDaemonState();
  if (!state) return null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    const resp = await fetch(`http://127.0.0.1:${state.port}/health`, { signal: controller.signal });
    clearTimeout(timer);
    if (resp.ok) return state;
  } catch {
    // stale state file
  }
  return null;
}

export async function callDaemonRpc<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
  const state = await isDaemonRunning();
  if (!state) {
    throw new Error("ZREA local daemon is not running.");
  }
  const resp = await fetch(`http://127.0.0.1:${state.port}/rpc`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-zrea-token": state.token
    },
    body: JSON.stringify({ method, params })
  });
  const payload = (await resp.json()) as { result?: T; error?: string };
  if (!resp.ok || payload.error) {
    throw new Error(payload.error ?? `Daemon RPC failed with HTTP ${resp.status}`);
  }
  return payload.result as T;
}
