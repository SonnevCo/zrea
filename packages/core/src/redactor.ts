export interface RedactionContext {
  counters: Record<string, number>;
  seenMap: Map<string, string>;
  counts: Record<string, number>;
}

export interface RedactionOutput<T> {
  value: T;
  redacted: boolean;
  summary: Record<string, number>;
}

interface SecretRule {
  label: string;
  regex: RegExp;
  replaceValueOnly?: boolean;
}

const SECRET_RULES: SecretRule[] = [
  // PEM Private keys
  {
    label: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g
  },
  // JWTs (header.payload.signature)
  {
    label: "JWT",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g
  },
  // Bearer / Basic auth headers or inline tokens
  {
    label: "BEARER_TOKEN",
    regex: /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})/gi,
    replaceValueOnly: true
  },
  {
    label: "BASIC_AUTH",
    regex: /\b(Basic\s+)([A-Za-z0-9+/=]{12,})/gi,
    replaceValueOnly: true
  },
  // OpenAI / Stripe / Anthropic / GitHub / Google / AWS / Slack keys
  {
    label: "API_KEY",
    regex: /\b(?:sk_(?:live|test|proj)_[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{20,}|rk_(?:live|test)_[A-Za-z0-9]{12,}|pk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{30,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{16,}|sb_secret_[A-Za-z0-9_-]{16,}|eyJhbGciOi[A-Za-z0-9._-]{20,})\b/g
  },
  // Query param or assignment secrets (password=, api_key=, access_token=, client_secret=)
  {
    label: "SECRET_PARAM",
    regex: /((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|session[_-]?id|auth[_-]?token|password|passwd|secret)\s*[:=]\s*["']?)([A-Za-z0-9._~+/=-]{8,})(["']?)/gi
  },
  // Email addresses (PII)
  {
    label: "EMAIL",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g
  },
  // US SSN-like patterns
  {
    label: "SSN",
    regex: /\b\d{3}-\d{2}-\d{4}\b/g
  }
];

const SENSITIVE_HEADER_KEYS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-session-token",
  "api-key",
  "apikey"
]);

const SENSITIVE_OBJECT_KEYS = new Set([
  "password",
  "passwd",
  "secret",
  "client_secret",
  "clientsecret",
  "api_key",
  "apikey",
  "access_token",
  "accesstoken",
  "refresh_token",
  "refreshtoken",
  "id_token",
  "idtoken",
  "token",
  "jwt",
  "cookie",
  "cookies",
  "authorization",
  "private_key",
  "privatekey",
  "ssn",
  "credit_card",
  "card_number"
]);

export function createRedactionContext(): RedactionContext {
  return {
    counters: {},
    seenMap: new Map<string, string>(),
    counts: {}
  };
}

function getPlaceholder(ctx: RedactionContext, label: string, raw: string): string {
  const key = `${label}::${raw}`;
  const existing = ctx.seenMap.get(key);
  if (existing) {
    ctx.counts[label] = (ctx.counts[label] ?? 0) + 1;
    return existing;
  }
  const next = (ctx.counters[label] ?? 0) + 1;
  ctx.counters[label] = next;
  const placeholder = `[REDACTED_${label}_${next}]`;
  ctx.seenMap.set(key, placeholder);
  ctx.counts[label] = (ctx.counts[label] ?? 0) + 1;
  return placeholder;
}

export function redactString(input: string, ctx: RedactionContext = createRedactionContext()): RedactionOutput<string> {
  if (!input) {
    return { value: input, redacted: false, summary: { ...ctx.counts } };
  }

  const beforeTotal = Object.values(ctx.counts).reduce((acc, n) => acc + n, 0);
  let output = input;

  for (const rule of SECRET_RULES) {
    if (rule.label === "SECRET_PARAM") {
      output = output.replace(rule.regex, (full, prefix: string, secretVal: string, suffix: string) => {
        if (secretVal.startsWith("[REDACTED_")) {
          return full;
        }
        return `${prefix}${getPlaceholder(ctx, rule.label, secretVal)}${suffix}`;
      });
    } else if (rule.replaceValueOnly) {
      output = output.replace(rule.regex, (full, prefix: string, secretVal: string) => {
        if (secretVal.startsWith("[REDACTED_")) {
          return full;
        }
        return `${prefix}${getPlaceholder(ctx, rule.label, secretVal)}`;
      });
    } else {
      output = output.replace(rule.regex, (match) => {
        if (match.startsWith("[REDACTED_")) {
          return match;
        }
        return getPlaceholder(ctx, rule.label, match);
      });
    }
  }

  const afterTotal = Object.values(ctx.counts).reduce((acc, n) => acc + n, 0);
  return {
    value: output,
    redacted: afterTotal > beforeTotal,
    summary: { ...ctx.counts }
  };
}

export function redactHeaders(
  headers: Record<string, string> | undefined,
  ctx: RedactionContext = createRedactionContext()
): Record<string, string> | undefined {
  if (!headers) return undefined;
  const result: Record<string, string> = {};
  for (const [key, val] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (SENSITIVE_HEADER_KEYS.has(lower)) {
      const label = lower.includes("cookie")
        ? "COOKIE"
        : lower.includes("auth")
          ? "AUTH_HEADER"
          : "API_KEY_HEADER";
      result[key] = getPlaceholder(ctx, label, val);
    } else {
      result[key] = redactString(val, ctx).value;
    }
  }
  return result;
}

export function redactValue<T>(value: T, ctx: RedactionContext = createRedactionContext()): RedactionOutput<T> {
  const beforeTotal = Object.values(ctx.counts).reduce((acc, n) => acc + n, 0);

  function walk(node: unknown, parentKey?: string): unknown {
    if (typeof node === "string") {
      if (parentKey && SENSITIVE_OBJECT_KEYS.has(parentKey.toLowerCase()) && node.length > 0) {
        if (node.startsWith("[REDACTED_")) return node;
        const label = parentKey.toLowerCase().includes("cookie")
          ? "COOKIE"
          : parentKey.toLowerCase().includes("email")
            ? "EMAIL"
            : "SECRET_FIELD";
        return getPlaceholder(ctx, label, node);
      }
      return redactString(node, ctx).value;
    }
    if (Array.isArray(node)) {
      return node.map((item) => walk(item));
    }
    if (node !== null && typeof node === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const lower = k.toLowerCase();
        if (lower === "request_headers" || lower === "response_headers" || lower === "headers") {
          if (v && typeof v === "object" && !Array.isArray(v)) {
            out[k] = redactHeaders(v as Record<string, string>, ctx);
            continue;
          }
        }
        out[k] = walk(v, k);
      }
      return out;
    }
    return node;
  }

  const redactedVal = walk(value) as T;
  const afterTotal = Object.values(ctx.counts).reduce((acc, n) => acc + n, 0);
  return {
    value: redactedVal,
    redacted: afterTotal > beforeTotal,
    summary: { ...ctx.counts }
  };
}
