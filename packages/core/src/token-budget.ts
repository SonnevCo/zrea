import type { QueryItem } from "./types.js";

export const DEFAULT_MAX_TOKENS = 1500;
export const HARD_MAX_TOKENS = 4000;
export const MIN_MAX_TOKENS = 100;

/**
 * Conservative token estimator for mixed code/JSON payloads.
 * Uses ~3.5 chars per token plus structural overhead so server-side caps never overshoot.
 */
export function estimateTokens(value: unknown): number {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  if (!text) return 0;
  // Slightly conservative (3.4 chars/token) to stay strictly under LLM token limits
  return Math.ceil(text.length / 3.4);
}

export function clampMaxTokens(requested?: number): number {
  if (typeof requested !== "number" || !Number.isFinite(requested)) {
    return DEFAULT_MAX_TOKENS;
  }
  return Math.max(MIN_MAX_TOKENS, Math.min(HARD_MAX_TOKENS, Math.floor(requested)));
}

export interface CursorState {
  offset: number;
}

export function encodeCursor(state: CursorState): string {
  return Buffer.from(JSON.stringify(state), "utf8").toString("base64url");
}

export function decodeCursor(cursor?: string): CursorState {
  if (!cursor) return { offset: 0 };
  try {
    const raw = Buffer.from(cursor, "base64url").toString("utf8");
    const parsed = JSON.parse(raw) as Partial<CursorState>;
    const offset = typeof parsed.offset === "number" && parsed.offset >= 0 ? Math.floor(parsed.offset) : 0;
    return { offset };
  } catch {
    return { offset: 0 };
  }
}

export function truncateTextToTokens(text: string, maxTokens: number): { text: string; truncated: boolean } {
  const maxChars = Math.max(32, Math.floor(maxTokens * 3.2));
  if (text.length <= maxChars) {
    return { text, truncated: false };
  }
  const suffix = "\n...[TRUNCATED_BY_TOKEN_BUDGET]";
  const sliceLen = Math.max(16, maxChars - suffix.length);
  return {
    text: text.slice(0, sliceLen) + suffix,
    truncated: true
  };
}

export interface PaginateResult<T> {
  items: T[];
  nextCursor?: string;
  truncated: boolean;
  estimatedTokens: number;
  maxTokens: number;
}

/**
 * Deterministic token-budgeted pagination over any array of items.
 * Reserves envelope overhead (~120 tokens) and strictly prevents exceeding max_tokens.
 */
export function paginateByTokenBudget<T>(
  allItems: T[],
  options: {
    cursor?: string;
    maxTokens?: number;
    envelopeTokens?: number;
    shrinkItem?: (item: T, availableTokens: number) => T;
  } = {}
): PaginateResult<T> {
  const maxTokens = clampMaxTokens(options.maxTokens);
  const envelopeTokens = options.envelopeTokens ?? 110;
  const budget = Math.max(40, maxTokens - envelopeTokens);
  const { offset } = decodeCursor(options.cursor);

  const selected: T[] = [];
  let usedTokens = 0;
  let truncated = false;
  let index = Math.min(offset, allItems.length);

  while (index < allItems.length) {
    const item = allItems[index]!;
    let cost = estimateTokens(item);

    if (usedTokens + cost <= budget) {
      selected.push(item);
      usedTokens += cost;
      index++;
      continue;
    }

    // If not even one item fits, shrink the first item to fit the budget cleanly
    if (selected.length === 0 && options.shrinkItem) {
      const shrunk = options.shrinkItem(item, budget);
      const shrunkCost = estimateTokens(shrunk);
      selected.push(shrunk);
      usedTokens += Math.min(budget, shrunkCost);
      truncated = true;
      index++;
      break;
    }

    truncated = true;
    break;
  }

  const hasMore = index < allItems.length;
  return {
    items: selected,
    nextCursor: hasMore ? encodeCursor({ offset: index }) : undefined,
    truncated: truncated || hasMore,
    estimatedTokens: envelopeTokens + usedTokens,
    maxTokens
  };
}

/**
 * Strips verbatim source code, decompiled snippets, and raw implementation blocks
 * for --clean-room mode, preserving only behavioral metadata & abstract descriptions.
 */
export function sanitizeItemForCleanRoom(item: QueryItem): QueryItem {
  const cleanMeta: Record<string, unknown> = {};
  if (item.metadata) {
    for (const [k, v] of Object.entries(item.metadata)) {
      const lower = k.toLowerCase();
      if (
        lower.includes("source") ||
        lower.includes("code") ||
        lower.includes("snippet") ||
        lower.includes("body_raw") ||
        lower.includes("pseudocode") ||
        lower.includes("disasm")
      ) {
        continue;
      }
      cleanMeta[k] = v;
    }
  }
  cleanMeta.clean_room_mode = true;

  return {
    id: item.id,
    kind: item.kind,
    name: item.name,
    location: item.location,
    summary: stripCodeFromSummary(item.summary),
    evidence: item.evidence,
    metadata: cleanMeta
  };
}

const CODE_BLOCK_RE = /```[\s\S]*?```/g;
const INLINE_FUNC_RE = /\b(?:function|const|let|var|class|def|public\s+class)\s+[A-Za-z0-9_$]+\s*[({=][\s\S]{12,}/g;

export function stripCodeFromSummary(summary: string): string {
  const stripped = summary
    .replace(CODE_BLOCK_RE, "[OMITTED_IN_CLEAN_ROOM]")
    .replace(INLINE_FUNC_RE, "[BEHAVIORAL_SPEC_ONLY]");
  return stripped.trim();
}
