import {
  clampMaxTokens,
  paginateByTokenBudget,
  type ArtifactRecord,
  type DiffEntry,
  type DiffFocus,
  type DiffInput,
  type DiffOutput,
  type SessionRecord
} from "@sonnevhq/zrea-core";
import type { ZreaEngine } from "@sonnevhq/zrea-analyzers";

const DEFAULT_FOCUS: DiffFocus[] = [
  "endpoints",
  "feature_flags",
  "ipc",
  "sdks",
  "permissions",
  "security",
  "symbols"
];

async function resolveSession(engine: ZreaEngine, targetOrSessionId: string): Promise<SessionRecord> {
  const existing = engine.store.getSession(targetOrSessionId);
  if (existing) return existing;
  const probed = await engine.probe({ target: targetOrSessionId });
  const loaded = engine.store.getSession(probed.session_id);
  if (!loaded) {
    throw new Error(`Failed to resolve session for target "${targetOrSessionId}"`);
  }
  return loaded;
}

function extractCategoryMap(
  session: SessionRecord,
  artifacts: ArtifactRecord[],
  category: DiffFocus
): Map<string, { value: unknown; summary: string; evidence: DiffEntry["evidence"] }> {
  const map = new Map<string, { value: unknown; summary: string; evidence: DiffEntry["evidence"] }>();

  switch (category) {
    case "endpoints": {
      for (const a of artifacts.filter((x) => x.kind === "endpoints")) {
        map.set(a.name, { value: a.metadata ?? a.summary, summary: a.summary, evidence: a.evidence });
      }
      break;
    }
    case "feature_flags": {
      for (const a of artifacts.filter(
        (x) => x.kind === "configs" && (x.name.startsWith("feature_flag:") || x.metadata?.config_type === "feature_flag")
      )) {
        const key = a.name.replace(/^feature_flag:/, "");
        map.set(key, {
          value: a.metadata?.default_value ?? true,
          summary: a.summary,
          evidence: a.evidence
        });
      }
      break;
    }
    case "ipc": {
      for (const a of artifacts.filter((x) => x.kind === "ipc")) {
        map.set(a.name, {
          value: {
            direction: a.metadata?.direction,
            main: a.metadata?.main_handlers,
            renderer: a.metadata?.renderer_calls,
            exposed: a.metadata?.exposed_methods
          },
          summary: a.summary,
          evidence: a.evidence
        });
      }
      break;
    }
    case "sdks": {
      for (const sdk of session.detected_sdks) {
        map.set(sdk, { value: sdk, summary: `SDK ${sdk}`, evidence: "seen" });
      }
      for (const a of artifacts.filter((x) => x.kind === "sdk_usage")) {
        map.set(a.name, { value: a.name, summary: a.summary, evidence: a.evidence });
      }
      break;
    }
    case "permissions": {
      for (const a of artifacts.filter(
        (x) => x.kind === "configs" && (x.name.startsWith("permission:") || x.metadata?.config_type === "permission")
      )) {
        const key = a.name.replace(/^permission:/, "");
        map.set(key, { value: key, summary: a.summary, evidence: a.evidence });
      }
      break;
    }
    case "security": {
      for (const a of artifacts.filter(
        (x) => x.kind === "configs" && x.metadata?.config_type === "security"
      )) {
        map.set(a.name, { value: a.metadata, summary: a.summary, evidence: a.evidence });
      }
      break;
    }
    case "symbols": {
      for (const a of artifacts.filter((x) => x.kind === "symbols")) {
        map.set(a.name, { value: a.location, summary: a.summary, evidence: a.evidence });
      }
      break;
    }
  }

  return map;
}

export async function runDiff(engine: ZreaEngine, input: DiffInput): Promise<DiffOutput> {
  const focus = input.focus && input.focus.length > 0 ? input.focus : DEFAULT_FOCUS;
  const maxTokens = clampMaxTokens(input.max_tokens);

  const sessionA = await resolveSession(engine, input.target_a);
  const sessionB = await resolveSession(engine, input.target_b);

  const artifactsA = engine.store.getArtifacts(sessionA.session_id);
  const artifactsB = engine.store.getArtifacts(sessionB.session_id);

  const changes: DiffEntry[] = [];

  for (const cat of focus) {
    const mapA = extractCategoryMap(sessionA, artifactsA, cat);
    const mapB = extractCategoryMap(sessionB, artifactsB, cat);

    for (const [key, itemB] of mapB.entries()) {
      const itemA = mapA.get(key);
      if (!itemA) {
        changes.push({
          category: cat,
          change: "added",
          key,
          after: itemB.value,
          summary: `[+${cat}] Added ${key}: ${itemB.summary}`,
          evidence: itemB.evidence
        });
      } else if (JSON.stringify(itemA.value) !== JSON.stringify(itemB.value)) {
        changes.push({
          category: cat,
          change: "modified",
          key,
          before: itemA.value,
          after: itemB.value,
          summary: `[~${cat}] Modified ${key}`,
          evidence: itemB.evidence
        });
      }
    }

    for (const [key, itemA] of mapA.entries()) {
      if (!mapB.has(key)) {
        changes.push({
          category: cat,
          change: "removed",
          key,
          before: itemA.value,
          summary: `[-${cat}] Removed ${key}: ${itemA.summary}`,
          evidence: itemA.evidence
        });
      }
    }
  }

  // Deterministic ordering: endpoints -> feature_flags -> ipc -> security -> permissions -> sdks -> symbols
  const priority: Record<DiffFocus, number> = {
    endpoints: 1,
    feature_flags: 2,
    ipc: 3,
    security: 4,
    permissions: 5,
    sdks: 6,
    symbols: 7
  };
  changes.sort((a, b) => {
    const p = (priority[a.category] ?? 99) - (priority[b.category] ?? 99);
    if (p !== 0) return p;
    return a.key.localeCompare(b.key);
  });

  const added = changes.filter((c) => c.change === "added").length;
  const removed = changes.filter((c) => c.change === "removed").length;
  const modified = changes.filter((c) => c.change === "modified").length;

  const paged = paginateByTokenBudget(changes, {
    maxTokens,
    envelopeTokens: 140
  });

  return {
    session_a: sessionA.session_id,
    session_b: sessionB.session_id,
    target_a: sessionA.target,
    target_b: sessionB.target,
    focus,
    summary: {
      added,
      removed,
      modified,
      total: changes.length
    },
    changes: paged.items,
    truncated: paged.truncated,
    estimated_tokens: paged.estimatedTokens
  };
}
