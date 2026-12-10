import {
  AnalyzerRegistry,
  assertTargetInScope,
  clampMaxTokens,
  createRedactionContext,
  detectInstalledEngines,
  fingerprintTarget,
  loadScopeConfig,
  normalizeTargetPath,
  paginateByTokenBudget,
  redactValue,
  sanitizeItemForCleanRoom,
  SessionStore,
  truncateTextToTokens,
  type AnalyzerPlugin,
  type ArtifactRecord,
  type ProbeInput,
  type ProbeOutput,
  type QueryInput,
  type QueryItem,
  type QueryOutput,
  type ScopeConfig,
  type SessionRecord,
  type TraceInput,
  type TraceOutput
} from "@sonnevhq/zrea-core";
import { JsWebAnalyzer } from "./js-deobf/index.js";
import { ElectronAnalyzer } from "./electron/index.js";
import { runRuntimeTrace, WebUrlAnalyzer } from "./web-cdp/index.js";
import { ApkAnalyzer } from "./apk/index.js";
import { DotNetUnityAnalyzer } from "./dotnet-unity/index.js";
import { NativeBinaryAnalyzer } from "./native-bridge/index.js";
import { FirmwareNetAnalyzer } from "./firmware-net/index.js";

export interface ZreaEngineOptions {
  dbPath?: string;
  scopeConfig?: ScopeConfig;
  plugins?: AnalyzerPlugin[];
}

function matchesSelector(item: ArtifactRecord, selector: string): boolean {
  const trimmed = selector.trim();
  if (!trimmed || trimmed === "*" || trimmed === ".*") return true;
  const hay = `${item.name}\n${item.location}\n${item.summary}`;
  try {
    return new RegExp(trimmed, "i").test(hay);
  } catch {
    return hay.toLowerCase().includes(trimmed.toLowerCase());
  }
}

export class ZreaEngine {
  public readonly store: SessionStore;
  public readonly registry: AnalyzerRegistry;
  private readonly scopeConfig: ScopeConfig;

  constructor(options: ZreaEngineOptions = {}) {
    this.store = new SessionStore(options.dbPath);
    this.scopeConfig = options.scopeConfig ?? loadScopeConfig();
    this.registry = new AnalyzerRegistry();

    const defaultPlugins: AnalyzerPlugin[] = [
      new ElectronAnalyzer(),
      new JsWebAnalyzer(),
      new WebUrlAnalyzer(),
      new ApkAnalyzer(),
      new DotNetUnityAnalyzer(),
      new NativeBinaryAnalyzer(),
      new FirmwareNetAnalyzer()
    ];

    for (const plugin of defaultPlugins) {
      this.registry.register(plugin);
    }
    for (const extra of options.plugins ?? []) {
      this.registry.register(extra);
    }
  }

  public close(): void {
    this.store.close();
  }

  public async probe(input: ProbeInput): Promise<ProbeOutput> {
    assertTargetInScope(input.target, this.scopeConfig);
    const normalizedTarget = normalizeTargetPath(input.target);
    const cleanRoom = Boolean(input.clean_room);

    const fp = fingerprintTarget(normalizedTarget);
    const installedEngines = detectInstalledEngines()
      .filter((e) => e.installed)
      .map((e) => e.name);

    // Content-hash cache hit: return immediately in milliseconds without re-parsing
    const cached = this.store.findSessionByHash(fp.targetHash, cleanRoom);
    if (cached && cached.target === normalizedTarget) {
      return {
        session_id: cached.session_id,
        target_type: cached.target_type,
        frameworks: cached.frameworks,
        detected_sdks: cached.detected_sdks,
        entry_points: cached.entry_points,
        available_engines: installedEngines,
        recommended_queries: cached.recommended_queries,
        warnings: cached.warnings.length > 0 ? cached.warnings : undefined,
        cached: true,
        target_hash: cached.target_hash,
        clean_room: cached.clean_room
      };
    }

    const sessionId = this.store.generateSessionId(fp.targetHash);
    const plugins = this.registry.resolveFor(normalizedTarget, fp.targetType);

    const frameworks = new Set<string>(fp.frameworks);
    const sdks = new Set<string>(fp.detectedSdks);
    const entryPoints = [...fp.entryPoints];
    const warnings = [...fp.warnings];
    const recommendedQueries = new Set<string>();
    const allArtifacts: ArtifactRecord[] = [];

    for (const plugin of plugins) {
      try {
        const res = await plugin.analyze({
          sessionId,
          target: normalizedTarget,
          targetType: fp.targetType,
          goal: input.goal,
          cleanRoom,
          availableEngines: installedEngines,
          timeoutMs: this.scopeConfig.externalEngineTimeoutMs ?? 60000
        });
        res.frameworks?.forEach((f) => frameworks.add(f));
        res.detectedSdks?.forEach((s) => sdks.add(s));
        res.entryPoints?.forEach((ep) => {
          if (!entryPoints.some((x) => x.path === ep.path && x.kind === ep.kind)) {
            entryPoints.push(ep);
          }
        });
        res.recommendedQueries?.forEach((q) => recommendedQueries.add(q));
        res.warnings?.forEach((w) => warnings.push(w));
        allArtifacts.push(...res.artifacts);
      } catch (err) {
        warnings.push(`Analyzer "${plugin.id}" encountered an error: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if (recommendedQueries.size === 0) {
      recommendedQueries.add("manifest");
      recommendedQueries.add("strings");
    }

    // Always redact before storing into local index
    const redCtx = createRedactionContext();
    const redactedArtifacts = allArtifacts.map((art) => redactValue(art, redCtx).value);

    const now = new Date().toISOString();
    const session: SessionRecord = {
      session_id: sessionId,
      target: normalizedTarget,
      target_hash: fp.targetHash,
      target_type: fp.targetType,
      frameworks: Array.from(frameworks),
      detected_sdks: Array.from(sdks).sort(),
      entry_points: entryPoints,
      available_engines: installedEngines,
      recommended_queries: Array.from(recommendedQueries),
      warnings,
      clean_room: cleanRoom,
      created_at: now,
      updated_at: now
    };

    this.store.upsertSession(session);
    this.store.replaceArtifacts(sessionId, redactedArtifacts);

    return {
      session_id: session.session_id,
      target_type: session.target_type,
      frameworks: session.frameworks,
      detected_sdks: session.detected_sdks,
      entry_points: session.entry_points,
      available_engines: session.available_engines,
      recommended_queries: session.recommended_queries,
      warnings: session.warnings.length > 0 ? session.warnings : undefined,
      cached: false,
      target_hash: session.target_hash,
      clean_room: session.clean_room
    };
  }

  public async query(input: QueryInput): Promise<QueryOutput> {
    const session = this.store.getSession(input.session_id);
    if (!session) {
      throw new Error(`Unknown session_id "${input.session_id}". Run probe() first.`);
    }

    const cleanRoom = Boolean(input.clean_room || session.clean_room);
    const maxTokens = clampMaxTokens(input.max_tokens ?? this.scopeConfig.defaultMaxTokens);
    const rawArtifacts = this.store.getArtifacts(input.session_id, input.kind);

    const matched = rawArtifacts.filter((art) => matchesSelector(art, input.selector));

    const redCtx = createRedactionContext();
    const prepared: QueryItem[] = matched.map((art) => {
      const baseItem: QueryItem = {
        id: art.id,
        kind: art.kind,
        name: art.name,
        location: art.location,
        summary: art.summary,
        evidence: art.evidence,
        content: art.content,
        metadata: art.metadata
      };
      const cleanItem = cleanRoom ? sanitizeItemForCleanRoom(baseItem) : baseItem;
      return redactValue(cleanItem, redCtx).value;
    });

    const page = paginateByTokenBudget(prepared, {
      cursor: input.cursor,
      maxTokens,
      envelopeTokens: 110,
      shrinkItem: (item, availableTokens) => {
        const clone: QueryItem = { ...item };
        if (clone.content) {
          clone.content = truncateTextToTokens(clone.content, Math.max(20, availableTokens - 60)).text;
        }
        clone.summary = truncateTextToTokens(clone.summary, Math.max(20, availableTokens - 30)).text;
        return clone;
      }
    });

    return {
      session_id: input.session_id,
      kind: input.kind,
      selector: input.selector,
      items: page.items,
      total_matched: prepared.length,
      returned_count: page.items.length,
      next_cursor: page.nextCursor,
      truncated: page.truncated,
      estimated_tokens: page.estimatedTokens,
      max_tokens: page.maxTokens,
      clean_room: cleanRoom,
      redacted: true
    };
  }

  public async trace(input: TraceInput): Promise<TraceOutput> {
    const session = this.store.getSession(input.session_id);
    if (!session) {
      throw new Error(`Unknown session_id "${input.session_id}". Run probe() first.`);
    }
    if (input.url_or_launch) {
      assertTargetInScope(input.url_or_launch, this.scopeConfig);
    }

    const result = await runRuntimeTrace(input, session.target);

    if (result.events.length > 0) {
      this.store.addTraceEvents(result.events);
      // Index discovered HTTP/WS endpoints into session artifacts so query() & verify() can immediately use them
      const derivedArtifacts: ArtifactRecord[] = result.events.map((ev) => ({
        session_id: input.session_id,
        kind: "endpoints",
        name: `${ev.method ?? ev.protocol.toUpperCase()} ${ev.target}`,
        location: `trace:${ev.mode}:${ev.id}`,
        summary: `Observed ${ev.protocol.toUpperCase()} ${ev.method ?? ""} ${ev.target} -> status ${ev.status ?? "n/a"}`,
        evidence: "seen",
        metadata: {
          protocol: ev.protocol === "websocket" ? "websocket" : "rest",
          method: ev.method ?? "GET",
          path: ev.target,
          status: ev.status,
          from_trace: true
        }
      }));
      this.store.addArtifacts(derivedArtifacts);
    }

    return result;
  }
}
