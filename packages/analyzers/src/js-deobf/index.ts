import fs from "node:fs";
import path from "node:path";
import {
  detectSdksInText,
  redactString,
  type AnalysisContext,
  type AnalyzerPlugin,
  type AnalyzerResult,
  type ArtifactRecord,
  type EntryPoint
} from "@sonnevhq/zrea-core";

export interface JsAnalysisBundleOutput {
  artifacts: ArtifactRecord[];
  frameworks: string[];
  sdks: string[];
  entryPoints: EntryPoint[];
}

const HTTP_FETCH_RE = /\bfetch\s*\(\s*[`'"]([^`'"\n]{2,200})[`'"](?:\s*,\s*\{([\s\S]{0,240}?)\})?/g;
const AXIOS_RE = /\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*[`'"]([^`'"\n]{2,200})[`'"]/gi;
const ROUTE_LITERAL_RE = /[`'"](\/(?:api|v\d+|graphql|trpc|auth|oauth|rpc|webhook)[A-Za-z0-9_/:.?&=-]{0,160})[`'"]/g;
const GRAPHQL_OP_RE = /\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*\{/g;
const TRPC_RE = /\btrpc\.([A-Za-z0-9_.]+)\.(useQuery|useMutation|query|mutate)\b/g;
const WS_URL_RE = /[`'"](wss?:\/\/[^`'"\s]{4,200})[`'"]/g;
const FEATURE_FLAG_RE =
  /\b(?:isFeatureEnabled|useFeatureFlag|useFlag|getFlag|checkGate|hasFeature|featureFlags?\[|flags?\.)\s*\(?\s*['"]([A-Za-z0-9_.:-]{2,80})['"]/g;
const FEATURE_FLAG_OBJ_RE = /\b(?:FEATURE_FLAGS|featureFlags|flags)\s*[:=]\s*\{([\s\S]{0,600}?)\}/g;
const EXPORT_SYMBOL_RE = /\b(?:export\s+(?:async\s+)?(?:function|class|const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:function|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\()/g;
const ENV_CONFIG_RE = /\b(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{2,64})\b/g;

function extractMethodFromOptions(optText?: string): string {
  if (!optText) return "GET";
  const match = /\bmethod\s*:\s*['"]([A-Za-z]+)['"]/i.exec(optText);
  return match?.[1]?.toUpperCase() ?? "GET";
}

function sliceContextAround(text: string, index: number, radius = 140): string {
  const start = Math.max(0, index - radius);
  const end = Math.min(text.length, index + radius);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}

/**
 * Analyzes a single JS/TS/HTML/JSON/source-map string without ever dumping massive minified blobs directly into context.
 */
export function analyzeJavaScriptContent(
  sessionId: string,
  relPath: string,
  rawText: string,
  cleanRoom: boolean
): JsAnalysisBundleOutput {
  // Bound single-file scanning to 4 MB to keep sub-second speed even on huge bundles
  const text = rawText.length > 4 * 1024 * 1024 ? rawText.slice(0, 4 * 1024 * 1024) : rawText;
  const artifacts: ArtifactRecord[] = [];
  const frameworks = new Set<string>();
  const sdks = new Set<string>(detectSdksInText(text));
  const entryPoints: EntryPoint[] = [];

  if (/webpackChunk|__webpack_require__/.test(text)) frameworks.add("Webpack");
  if (/__NEXT_DATA__|_next\/static/.test(text)) frameworks.add("Next.js");
  if (/import\.meta\.env|__vite_preload/.test(text)) frameworks.add("Vite");
  if (/createElement|react-dom|__REACT_DEVTOOLS/.test(text)) frameworks.add("React");

  const seenEndpoints = new Set<string>();

  // 1. fetch() calls
  for (const m of text.matchAll(HTTP_FETCH_RE)) {
    const url = redactString(m[1]!).value;
    const method = extractMethodFromOptions(m[2]);
    const key = `${method} ${url}`;
    if (seenEndpoints.has(key)) continue;
    seenEndpoints.add(key);
    artifacts.push({
      session_id: sessionId,
      kind: "endpoints",
      name: key,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `HTTP ${method} request to ${url} observed via fetch()`,
      content: cleanRoom ? undefined : redactString(sliceContextAround(text, m.index ?? 0)).value,
      evidence: "seen",
      metadata: { protocol: "rest", method, path: url, via: "fetch" }
    });
  }

  // 2. axios.* calls
  for (const m of text.matchAll(AXIOS_RE)) {
    const method = m[1]!.toUpperCase();
    const url = redactString(m[2]!).value;
    const key = `${method} ${url}`;
    if (seenEndpoints.has(key)) continue;
    seenEndpoints.add(key);
    artifacts.push({
      session_id: sessionId,
      kind: "endpoints",
      name: key,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `HTTP ${method} request to ${url} observed via axios`,
      content: cleanRoom ? undefined : redactString(sliceContextAround(text, m.index ?? 0)).value,
      evidence: "seen",
      metadata: { protocol: "rest", method, path: url, via: "axios" }
    });
  }

  // 3. Route literals (/api/..., /v1/..., /graphql, /trpc/...)
  for (const m of text.matchAll(ROUTE_LITERAL_RE)) {
    const route = redactString(m[1]!).value;
    const key = `ROUTE ${route}`;
    if (seenEndpoints.has(key) || seenEndpoints.has(`GET ${route}`) || seenEndpoints.has(`POST ${route}`)) {
      continue;
    }
    seenEndpoints.add(key);
    artifacts.push({
      session_id: sessionId,
      kind: "endpoints",
      name: `GET ${route}`,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `API route literal ${route} found in bundle`,
      content: cleanRoom ? undefined : redactString(sliceContextAround(text, m.index ?? 0, 100)).value,
      evidence: "inferred",
      metadata: { protocol: route.includes("graphql") ? "graphql" : route.includes("trpc") ? "trpc" : "rest", method: "GET", path: route }
    });
  }

  // 4. GraphQL operations
  const seenGql = new Set<string>();
  for (const m of text.matchAll(GRAPHQL_OP_RE)) {
    const opType = m[1]!;
    const opName = m[2]!;
    const key = `GQL ${opType} ${opName}`;
    if (seenGql.has(key)) continue;
    seenGql.add(key);
    artifacts.push({
      session_id: sessionId,
      kind: "endpoints",
      name: key,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `GraphQL ${opType} "${opName}"`,
      content: cleanRoom ? undefined : redactString(sliceContextAround(text, m.index ?? 0, 160)).value,
      evidence: "seen",
      metadata: { protocol: "graphql", operationType: opType, operationName: opName, method: "POST", path: "/graphql" }
    });
  }

  // 5. tRPC procedures
  const seenTrpc = new Set<string>();
  for (const m of text.matchAll(TRPC_RE)) {
    const proc = m[1]!;
    const hook = m[2]!;
    const key = `tRPC ${proc}`;
    if (seenTrpc.has(key)) continue;
    seenTrpc.add(key);
    artifacts.push({
      session_id: sessionId,
      kind: "endpoints",
      name: key,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `tRPC procedure "${proc}" invoked via ${hook}`,
      evidence: "seen",
      metadata: { protocol: "trpc", procedure: proc, hook, method: hook.toLowerCase().includes("mutat") ? "POST" : "GET", path: `/trpc/${proc}` }
    });
  }

  // 6. WebSocket endpoints
  const seenWs = new Set<string>();
  for (const m of text.matchAll(WS_URL_RE)) {
    const wsUrl = redactString(m[1]!).value;
    if (seenWs.has(wsUrl)) continue;
    seenWs.add(wsUrl);
    artifacts.push({
      session_id: sessionId,
      kind: "endpoints",
      name: `WS ${wsUrl}`,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `WebSocket endpoint ${wsUrl}`,
      evidence: "seen",
      metadata: { protocol: "websocket", path: wsUrl, method: "WS" }
    });
  }

  // 7. Feature flags (configs)
  const seenFlags = new Set<string>();
  for (const m of text.matchAll(FEATURE_FLAG_RE)) {
    const flag = m[1]!;
    if (seenFlags.has(flag)) continue;
    seenFlags.add(flag);
    artifacts.push({
      session_id: sessionId,
      kind: "configs",
      name: `feature_flag:${flag}`,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `Feature flag "${flag}" checked at runtime`,
      evidence: "seen",
      metadata: { config_type: "feature_flag", flag_name: flag }
    });
  }
  for (const m of text.matchAll(FEATURE_FLAG_OBJ_RE)) {
    const block = m[1] ?? "";
    const pairs = block.matchAll(/['"]?([A-Za-z0-9_.-]{2,64})['"]?\s*:\s*(true|false|['"][^'"]{0,64}['"]|\d+)/g);
    for (const pair of pairs) {
      const flag = pair[1]!;
      const rawVal = pair[2]!;
      if (seenFlags.has(flag)) continue;
      seenFlags.add(flag);
      artifacts.push({
        session_id: sessionId,
        kind: "configs",
        name: `feature_flag:${flag}`,
        location: `${relPath}@${m.index ?? 0}`,
        summary: `Feature flag "${flag}" default=${rawVal}`,
        evidence: "seen",
        metadata: { config_type: "feature_flag", flag_name: flag, default_value: rawVal }
      });
    }
  }

  // 8. Env keys (configs)
  const seenEnv = new Set<string>();
  for (const m of text.matchAll(ENV_CONFIG_RE)) {
    const key = m[1]!;
    if (seenEnv.has(key)) continue;
    seenEnv.add(key);
    artifacts.push({
      session_id: sessionId,
      kind: "configs",
      name: `env:${key}`,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `Environment config key ${key}`,
      evidence: "seen",
      metadata: { config_type: "env", env_key: key }
    });
  }

  // 9. Symbols (bounded to top 80 per file to prevent noise)
  const seenSymbols = new Set<string>();
  for (const m of text.matchAll(EXPORT_SYMBOL_RE)) {
    if (seenSymbols.size >= 80) break;
    const sym = m[1] ?? m[2];
    if (!sym || sym.length < 2 || seenSymbols.has(sym)) continue;
    seenSymbols.add(sym);
    artifacts.push({
      session_id: sessionId,
      kind: "symbols",
      name: sym,
      location: `${relPath}@${m.index ?? 0}`,
      summary: `Symbol "${sym}" declared in ${relPath}`,
      content: cleanRoom ? undefined : redactString(sliceContextAround(text, m.index ?? 0, 120)).value,
      evidence: "seen",
      metadata: { file: relPath, offset: m.index ?? 0 }
    });
  }

  // 10. SDK usage artifacts
  for (const sdk of sdks) {
    artifacts.push({
      session_id: sessionId,
      kind: "sdk_usage",
      name: sdk,
      location: relPath,
      summary: `Third-party SDK "${sdk}" detected in ${relPath}`,
      evidence: "seen",
      metadata: { sdk, file: relPath }
    });
  }

  // 11. Source map detection (.map or sourceMappingURL pragma)
  const smMatch = new RegExp("\\/\\/[#@]\\s*sourceMappingURL=([^\\s]+)").exec(text);
  if (smMatch) {
    artifacts.push({
      session_id: sessionId,
      kind: "ast",
      name: `sourcemap:${relPath}`,
      location: relPath,
      summary: `Source map reference detected: ${smMatch[1]}`,
      evidence: "seen",
      metadata: { sourceMappingURL: smMatch[1] }
    });
  }

  // 12. Redacted high-signal strings (URLs, domains, notable keys)
  const urlMatches = text.match(/https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=-]{6,180}/g) ?? [];
  const uniqueUrls = Array.from(new Set(urlMatches)).slice(0, 40);
  for (const rawUrl of uniqueUrls) {
    const red = redactString(rawUrl).value;
    artifacts.push({
      session_id: sessionId,
      kind: "strings",
      name: red,
      location: relPath,
      summary: `URL literal found in ${relPath}`,
      evidence: "seen",
      metadata: { string_kind: "url" }
    });
  }

  return {
    artifacts,
    frameworks: Array.from(frameworks),
    sdks: Array.from(sdks),
    entryPoints
  };
}

function parseSourceMapFile(sessionId: string, mapPath: string, relPath: string, cleanRoom: boolean): ArtifactRecord[] {
  const artifacts: ArtifactRecord[] = [];
  try {
    const parsed = JSON.parse(fs.readFileSync(mapPath, "utf8")) as {
      sources?: string[];
      sourcesContent?: Array<string | null>;
    };
    const sources = parsed.sources ?? [];
    for (let i = 0; i < Math.min(sources.length, 60); i++) {
      const srcName = sources[i] ?? `source_${i}`;
      const content = parsed.sourcesContent?.[i];
      artifacts.push({
        session_id: sessionId,
        kind: "ast",
        name: srcName,
        location: `${relPath}#sources[${i}]`,
        summary: `Recovered source module "${srcName}" from source map (${content ? `${content.length} bytes` : "no inline content"})`,
        content: !cleanRoom && content ? redactString(content.slice(0, 800)).value : undefined,
        evidence: "seen",
        metadata: { from_sourcemap: true, byte_length: content?.length ?? 0 }
      });
    }
  } catch {
    // ignore malformed source map
  }
  return artifacts;
}

function collectTargetFiles(target: string): Array<{ fullPath: string; relPath: string }> {
  const abs = path.resolve(target);
  const stat = fs.statSync(abs);
  if (stat.isFile()) {
    return [{ fullPath: abs, relPath: path.basename(abs) }];
  }
  const results: Array<{ fullPath: string; relPath: string }> = [];
  function walk(dir: string, depth: number): void {
    if (depth > 5 || results.length >= 250) return;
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
        const ext = path.extname(entry.name).toLowerCase();
        if ([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".json", ".map"].includes(ext)) {
          results.push({ fullPath: full, relPath: path.relative(abs, full).replace(/\\/g, "/") });
        }
      }
    }
  }
  walk(abs, 0);
  return results;
}

export class JsWebAnalyzer implements AnalyzerPlugin {
  public readonly id = "js-deobf";
  public readonly name = "Web / JS Bundle / Chrome Extension Analyzer";
  public readonly supportedTypes = ["web", "chrome_extension", "tauri"] as const;

  public canHandle(target: string, targetType: string): boolean {
    if (/^https?:\/\//i.test(target)) return false;
    return targetType === "web" || targetType === "chrome_extension" || targetType === "tauri";
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    const files = collectTargetFiles(ctx.target);
    const artifacts: ArtifactRecord[] = [];
    const frameworks = new Set<string>();
    const sdks = new Set<string>();
    const entryPoints: EntryPoint[] = [];
    const warnings: string[] = [];

    for (const file of files) {
      const ext = path.extname(file.fullPath).toLowerCase();
      if (ext === ".map") {
        artifacts.push(...parseSourceMapFile(ctx.sessionId, file.fullPath, file.relPath, ctx.cleanRoom));
        continue;
      }

      if (path.basename(file.fullPath) === "manifest.json" && ctx.targetType === "chrome_extension") {
        try {
          const mf = JSON.parse(fs.readFileSync(file.fullPath, "utf8")) as Record<string, unknown>;
          const permissions = [
            ...((mf.permissions as string[] | undefined) ?? []),
            ...((mf.host_permissions as string[] | undefined) ?? [])
          ];
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "manifest",
            name: String(mf.name ?? "chrome_extension"),
            location: file.relPath,
            summary: `Chrome Extension MV${mf.manifest_version ?? "?"} v${mf.version ?? "?"} with ${permissions.length} permission(s)`,
            content: ctx.cleanRoom ? undefined : redactString(JSON.stringify(mf, null, 2)).value,
            evidence: "seen",
            metadata: {
              manifest_version: mf.manifest_version,
              version: mf.version,
              permissions,
              content_scripts: mf.content_scripts,
              background: mf.background
            }
          });
          for (const perm of permissions) {
            artifacts.push({
              session_id: ctx.sessionId,
              kind: "configs",
              name: `permission:${perm}`,
              location: file.relPath,
              summary: `Extension permission "${perm}"`,
              evidence: "seen",
              metadata: { config_type: "permission", permission: perm }
            });
          }
        } catch {
          warnings.push(`Failed to parse manifest.json at ${file.relPath}`);
        }
        continue;
      }

      if (path.basename(file.fullPath) === "tauri.conf.json") {
        try {
          const conf = JSON.parse(fs.readFileSync(file.fullPath, "utf8")) as Record<string, unknown>;
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "manifest",
            name: "tauri.conf.json",
            location: file.relPath,
            summary: "Tauri application configuration manifest",
            content: ctx.cleanRoom ? undefined : redactString(JSON.stringify(conf, null, 2)).value,
            evidence: "seen",
            metadata: { config_type: "tauri_manifest" }
          });
        } catch {
          warnings.push(`Failed to parse ${file.relPath}`);
        }
        continue;
      }

      if ([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm"].includes(ext)) {
        try {
          const raw = fs.readFileSync(file.fullPath, "utf8");
          const res = analyzeJavaScriptContent(ctx.sessionId, file.relPath, raw, ctx.cleanRoom);
          artifacts.push(...res.artifacts);
          res.frameworks.forEach((f) => frameworks.add(f));
          res.sdks.forEach((s) => sdks.add(s));
          entryPoints.push(...res.entryPoints);
        } catch {
          warnings.push(`Skipped unreadable file: ${file.relPath}`);
        }
      }
    }

    return {
      artifacts,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(sdks),
      entryPoints,
      recommendedQueries: ["endpoints", "configs", "sdk_usage", "symbols", "manifest"],
      warnings
    };
  }
}
