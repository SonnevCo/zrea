import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import type { ScopeConfig } from "./types.js";

export function getZreaHomeDir(): string {
  if (process.env.ZREA_HOME) {
    return path.resolve(process.env.ZREA_HOME);
  }
  return path.join(os.homedir(), ".zrea");
}

export function getZreaConfigPath(): string {
  if (process.env.ZREA_CONFIG_PATH) {
    return path.resolve(process.env.ZREA_CONFIG_PATH);
  }
  return path.join(getZreaHomeDir(), "config.json");
}

export function loadScopeConfig(): ScopeConfig {
  const cfgPath = getZreaConfigPath();
  if (!fs.existsSync(cfgPath)) {
    return {
      allowRemoteUrls: true,
      defaultRedact: true,
      defaultMaxTokens: 1500,
      daemonPort: 47921,
      externalEngineTimeoutMs: 60000
    };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as ScopeConfig;
    return {
      allowRemoteUrls: parsed.allowRemoteUrls ?? true,
      defaultRedact: parsed.defaultRedact ?? true,
      defaultMaxTokens: parsed.defaultMaxTokens ?? 1500,
      daemonPort: parsed.daemonPort ?? 47921,
      externalEngineTimeoutMs: parsed.externalEngineTimeoutMs ?? 60000,
      allowlist: parsed.allowlist,
      denylist: parsed.denylist
    };
  } catch {
    return {
      allowRemoteUrls: true,
      defaultRedact: true,
      defaultMaxTokens: 1500,
      daemonPort: 47921,
      externalEngineTimeoutMs: 60000
    };
  }
}

export function saveScopeConfig(config: ScopeConfig): string {
  const cfgPath = getZreaConfigPath();
  fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
  fs.writeFileSync(cfgPath, JSON.stringify(config, null, 2) + "\n", "utf8");
  return cfgPath;
}

export function isUrlTarget(target: string): boolean {
  return /^https?:\/\//i.test(target.trim());
}

export function normalizeTargetPath(target: string): string {
  const trimmed = target.trim();
  if (isUrlTarget(trimmed)) {
    return trimmed;
  }
  return path.resolve(trimmed);
}

function matchesPattern(candidate: string, pattern: string): boolean {
  const normCandidate = candidate.replace(/\\/g, "/").toLowerCase();
  const normPattern = pattern.replace(/\\/g, "/").toLowerCase();
  if (normPattern.includes("*")) {
    const escaped = normPattern
      .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
      .replace(/\*/g, ".*");
    return new RegExp(`^${escaped}$`, "i").test(normCandidate);
  }
  return normCandidate === normPattern || normCandidate.startsWith(normPattern + "/") || normCandidate.startsWith(normPattern);
}

export function assertTargetInScope(target: string, config: ScopeConfig = loadScopeConfig()): void {
  const normalized = normalizeTargetPath(target);

  if (isUrlTarget(normalized) && config.allowRemoteUrls === false) {
    throw new Error(`Scope policy blocks remote URL targets: ${normalized}`);
  }

  if (config.denylist && config.denylist.length > 0) {
    for (const denied of config.denylist) {
      if (matchesPattern(normalized, denied)) {
        throw new Error(`Scope policy denies target "${normalized}" (matched denylist entry "${denied}").`);
      }
    }
  }

  if (config.allowlist && config.allowlist.length > 0) {
    const allowed = config.allowlist.some((entry) => matchesPattern(normalized, entry));
    if (!allowed) {
      throw new Error(
        `Scope policy rejected target "${normalized}". Add it to allowlist in ${getZreaConfigPath()}.`
      );
    }
  }
}

export interface SafeExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  timedOut: boolean;
}

/**
 * Cross-platform safe subprocess runner using execFile (never shell-interpolated).
 */
export function safeExecFile(
  command: string,
  args: string[],
  options: {
    cwd?: string;
    timeoutMs?: number;
    maxBufferBytes?: number;
    env?: NodeJS.ProcessEnv;
  } = {}
): Promise<SafeExecResult> {
  const timeoutMs = options.timeoutMs ?? 30000;
  const maxBuffer = options.maxBufferBytes ?? 16 * 1024 * 1024;

  return new Promise((resolve) => {
    const child = execFile(
      command,
      args,
      {
        cwd: options.cwd,
        timeout: timeoutMs,
        maxBuffer,
        env: options.env ?? process.env,
        windowsHide: true
      },
      (error, stdout, stderr) => {
        if (!error) {
          resolve({
            stdout: String(stdout ?? ""),
            stderr: String(stderr ?? ""),
            exitCode: 0,
            timedOut: false
          });
          return;
        }
        const errAny = error as NodeJS.ErrnoException & { killed?: boolean; signal?: string; code?: number | string };
        const timedOut = Boolean(errAny.killed && errAny.signal === "SIGTERM");
        const exitCode = typeof errAny.code === "number" ? errAny.code : 1;
        resolve({
          stdout: String(stdout ?? ""),
          stderr: String(stderr ?? errAny.message ?? ""),
          exitCode,
          timedOut
        });
      }
    );
    // Ensure stdin is closed so interactive CLIs never hang waiting for input
    child.stdin?.end();
  });
}

/**
 * Locate an executable on PATH without invoking a shell.
 */
export function resolveBinaryOnPath(names: string[]): string | undefined {
  const pathEnv = process.env.PATH ?? "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  const exts =
    process.platform === "win32"
      ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";").filter(Boolean)
      : [""];

  for (const rawName of names) {
    if (path.isAbsolute(rawName) && fs.existsSync(rawName)) {
      return rawName;
    }
    for (const dir of dirs) {
      for (const ext of exts) {
        const candidate = path.join(dir, rawName.endsWith(ext.toLowerCase()) ? rawName : rawName + ext);
        try {
          if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
            return candidate;
          }
        } catch {
          // ignore unreadable directories
        }
      }
    }
  }
  return undefined;
}
