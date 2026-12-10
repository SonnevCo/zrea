import fs from "node:fs";
import path from "node:path";
import * as asar from "@electron/asar";
import {
  redactString,
  type AnalysisContext,
  type AnalyzerPlugin,
  type AnalyzerResult,
  type ArtifactRecord,
  type EntryPoint
} from "@sonnevhq/zrea-core";
import { analyzeJavaScriptContent } from "../js-deobf/index.js";

export async function createAsarArchive(srcDir: string, destAsar: string): Promise<void> {
  await asar.createPackage(srcDir, destAsar);
}

const IPC_MAIN_RE = /\bipcMain\.(handle|handleOnce|on|once)\s*\(\s*['"]([^'"]{1,160})['"]/g;
const IPC_RENDERER_RE = /\bipcRenderer\.(invoke|send|sendSync|on|once)\s*\(\s*['"]([^'"]{1,160})['"]/g;
const CONTEXT_BRIDGE_RE = /\bcontextBridge\.exposeInMainWorld\s*\(\s*['"]([^'"]{1,120})['"]\s*,\s*\{([\s\S]{0,1600}?)\}\s*\)/g;
const BROWSER_WIN_RE = /\bnew\s+BrowserWindow\s*\(\s*\{([\s\S]{0,1200}?)\}\s*\)/g;

interface ElectronFileEntry {
  relPath: string;
  readText: () => string;
}

function listAsarEntries(asarPath: string): ElectronFileEntry[] {
  const entries = asar.listPackage(asarPath, { isPack: false });
  const files: ElectronFileEntry[] = [];
  for (const rawEntry of entries) {
    const normalized = rawEntry.replace(/^[/\\]+/, "").replace(/\\/g, "/");
    if (normalized.includes("node_modules/")) continue;
    const ext = path.extname(normalized).toLowerCase();
    if (![".js", ".mjs", ".cjs", ".json", ".html", ".ts"].includes(ext)) continue;
    files.push({
      relPath: `${path.basename(asarPath)}!/${normalized}`,
      readText: () => asar.extractFile(asarPath, normalized).toString("utf8")
    });
  }
  return files;
}

function listDirectoryEntries(dirPath: string): ElectronFileEntry[] {
  const files: ElectronFileEntry[] = [];
  function walk(dir: string, depth: number): void {
    if (depth > 5 || files.length >= 250) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        if (entry.name.toLowerCase().endsWith(".asar")) {
          files.push(...listAsarEntries(full));
          continue;
        }
        const ext = path.extname(entry.name).toLowerCase();
        if ([".js", ".mjs", ".cjs", ".json", ".html", ".ts"].includes(ext)) {
          files.push({
            relPath: path.relative(dirPath, full).replace(/\\/g, "/"),
            readText: () => fs.readFileSync(full, "utf8")
          });
        }
      }
    }
  }
  walk(dirPath, 0);
  return files;
}

export class ElectronAnalyzer implements AnalyzerPlugin {
  public readonly id = "electron";
  public readonly name = "Electron ASAR & IPC Architecture Analyzer";
  public readonly supportedTypes = ["electron"] as const;

  public canHandle(target: string, targetType: string): boolean {
    return targetType === "electron" || target.toLowerCase().endsWith(".asar");
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    const abs = path.resolve(ctx.target);
    const stat = fs.statSync(abs);
    const entries = stat.isFile() && abs.toLowerCase().endsWith(".asar") ? listAsarEntries(abs) : listDirectoryEntries(abs);

    const artifacts: ArtifactRecord[] = [];
    const frameworks = new Set<string>(["Electron"]);
    const sdks = new Set<string>();
    const entryPoints: EntryPoint[] = [];
    const warnings: string[] = [];

    // Track IPC channels across Main <-> Preload <-> Renderer
    const ipcGraph = new Map<
      string,
      {
        mainMethods: Set<string>;
        rendererMethods: Set<string>;
        locations: Set<string>;
      }
    >();

    const recordIpc = (channel: string, side: "main" | "renderer", method: string, loc: string) => {
      let node = ipcGraph.get(channel);
      if (!node) {
        node = { mainMethods: new Set(), rendererMethods: new Set(), locations: new Set() };
        ipcGraph.set(channel, node);
      }
      if (side === "main") node.mainMethods.add(method);
      else node.rendererMethods.add(method);
      node.locations.add(loc);
    };

    for (const entry of entries) {
      let text: string;
      try {
        text = entry.readText();
      } catch {
        continue;
      }

      if (entry.relPath.endsWith("package.json")) {
        try {
          const pkg = JSON.parse(text) as Record<string, unknown>;
          if (typeof pkg.main === "string") {
            entryPoints.push({ path: pkg.main, kind: "electron_main", evidence: "seen" });
          }
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "manifest",
            name: String(pkg.name ?? "electron-app"),
            location: entry.relPath,
            summary: `Electron package manifest v${pkg.version ?? "?"} (main: ${pkg.main ?? "unknown"})`,
            content: ctx.cleanRoom ? undefined : redactString(JSON.stringify(pkg, null, 2)).value,
            evidence: "seen",
            metadata: {
              name: pkg.name,
              version: pkg.version,
              main: pkg.main,
              electron_version: (pkg.dependencies as Record<string, unknown> | undefined)?.electron ??
                (pkg.devDependencies as Record<string, unknown> | undefined)?.electron
            }
          });
        } catch {
          warnings.push(`Could not parse Electron package.json at ${entry.relPath}`);
        }
        continue;
      }

      // 1. ipcMain handlers
      for (const m of text.matchAll(IPC_MAIN_RE)) {
        const method = m[1]!;
        const channel = m[2]!;
        recordIpc(channel, "main", `ipcMain.${method}`, entry.relPath);
      }

      // 2. ipcRenderer callers
      for (const m of text.matchAll(IPC_RENDERER_RE)) {
        const method = m[1]!;
        const channel = m[2]!;
        recordIpc(channel, "renderer", `ipcRenderer.${method}`, entry.relPath);
      }

      // 3. contextBridge.exposeInMainWorld preload bridge
      for (const m of text.matchAll(CONTEXT_BRIDGE_RE)) {
        const apiName = m[1]!;
        const body = m[2] ?? "";
        const exposedMethods = Array.from(
          new Set(
            Array.from(body.matchAll(/(?:^|[,{\n])\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*(?:async\s*)?(?:\(|function|[A-Za-z_$]+\s*=>)|\()/g))
              .map((x) => x[1]!)
          )
        );
        entryPoints.push({ path: entry.relPath, kind: "electron_preload", evidence: "seen" });
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "ipc",
          name: `contextBridge:${apiName}`,
          location: entry.relPath,
          summary: `Preload bridge exposes window.${apiName} with methods: ${exposedMethods.join(", ") || "(dynamic)"}`,
          evidence: "seen",
          metadata: {
            bridge_type: "contextBridge",
            api_name: apiName,
            exposed_methods: exposedMethods
          }
        });
      }

      // 4. BrowserWindow security posture
      for (const m of text.matchAll(BROWSER_WIN_RE)) {
        const opts = m[1] ?? "";
        const nodeIntegration = /nodeIntegration\s*:\s*true/.test(opts);
        const contextIsolationFalse = /contextIsolation\s*:\s*false/.test(opts);
        const sandboxFalse = /sandbox\s*:\s*false/.test(opts);
        const webSecurityFalse = /webSecurity\s*:\s*false/.test(opts);
        const preloadMatch = /preload\s*:\s*[^,\n}]+/.exec(opts);

        artifacts.push({
          session_id: ctx.sessionId,
          kind: "configs",
          name: `BrowserWindow:${entry.relPath}`,
          location: entry.relPath,
          summary: `BrowserWindow webPreferences (nodeIntegration=${nodeIntegration}, contextIsolation=${!contextIsolationFalse}, sandbox=${!sandboxFalse}, webSecurity=${!webSecurityFalse})`,
          evidence: "seen",
          metadata: {
            config_type: "security",
            nodeIntegration,
            contextIsolation: !contextIsolationFalse,
            sandbox: !sandboxFalse,
            webSecurity: !webSecurityFalse,
            preload_configured: Boolean(preloadMatch)
          }
        });
      }

      // 5. Run JS bundle analyzer on scripts inside ASAR/dir to extract APIs, flags, SDKs, symbols
      if (/\.(m|c)?js$|\.ts$|\.html$/i.test(entry.relPath)) {
        const jsOut = analyzeJavaScriptContent(ctx.sessionId, entry.relPath, text, ctx.cleanRoom);
        artifacts.push(...jsOut.artifacts);
        jsOut.frameworks.forEach((f) => frameworks.add(f));
        jsOut.sdks.forEach((s) => sdks.add(s));
      }
    }

    // Emit unified Main <-> Preload <-> Renderer IPC map artifacts
    for (const [channel, info] of ipcGraph.entries()) {
      const mainList = Array.from(info.mainMethods);
      const rendererList = Array.from(info.rendererMethods);
      const direction =
        mainList.length > 0 && rendererList.length > 0
          ? "bidirectional (Renderer <-> Main)"
          : mainList.length > 0
            ? "main-handled"
            : "renderer-invoked";

      artifacts.push({
        session_id: ctx.sessionId,
        kind: "ipc",
        name: channel,
        location: Array.from(info.locations).join(", "),
        summary: `IPC channel "${channel}" [${direction}] main=[${mainList.join(",") || "none"}] renderer=[${rendererList.join(",") || "none"}]`,
        evidence: "seen",
        metadata: {
          channel,
          direction,
          main_handlers: mainList,
          renderer_calls: rendererList,
          locations: Array.from(info.locations)
        }
      });
    }

    return {
      artifacts,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(sdks),
      entryPoints,
      recommendedQueries: ["ipc", "configs", "endpoints", "manifest", "sdk_usage"],
      warnings
    };
  }
}
