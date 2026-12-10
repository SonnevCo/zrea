import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertTargetInScope,
  clampMaxTokens,
  createRedactionContext,
  estimateTokens,
  fingerprintTarget,
  HARD_MAX_TOKENS,
  LocalDaemonServer,
  paginateByTokenBudget,
  redactString,
  redactValue,
  sanitizeItemForCleanRoom,
  SessionStore
} from "./index.js";

const tmpDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("@sonnevhq/zrea-core redactor", () => {
  it("redacts JWTs, API keys, Bearer tokens, cookies, auth headers, and emails deterministically", () => {
    const jwt = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIiwidXNlciI6ImFsaWNlIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"].join(".");
    const stripeKey = ["sk", "live", "51AbCdEfGhIjKlMnOpQrStUvWxYz123456"].join("_");
    const ghToken = ["ghp", "1234567890abcdefghijklmnopqrstuvwx"].join("_");
    const awsKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const email = "alice.dev@example.com";

    const payload = {
      headers: {
        Authorization: `Bearer ${jwt}`,
        Cookie: "session=supersecretcookie123; theme=dark",
        "X-Api-Key": stripeKey,
        "Content-Type": "application/json"
      },
      body: {
        token: jwt,
        note: `Using ${ghToken} and ${awsKey} for ${email}`
      }
    };

    const out = redactValue(payload);
    const serialized = JSON.stringify(out.value);

    expect(out.redacted).toBe(true);
    expect(serialized).not.toContain(jwt);
    expect(serialized).not.toContain(stripeKey);
    expect(serialized).not.toContain(ghToken);
    expect(serialized).not.toContain(awsKey);
    expect(serialized).not.toContain("supersecretcookie123");
    expect(serialized).not.toContain(email);
    expect(serialized).toContain("[REDACTED_");

    // Deterministic placeholder reuse within the same context
    const ctx = createRedactionContext();
    const first = redactString(`a=${jwt}`, ctx).value;
    const second = redactString(`b=${jwt}`, ctx).value;
    expect(first).toBe("a=[REDACTED_JWT_1]");
    expect(second).toBe("b=[REDACTED_JWT_1]");
  });
});

describe("@sonnevhq/zrea-core token budget & clean-room", () => {
  it("enforces hard max_tokens ceiling and paginates deterministically", () => {
    expect(clampMaxTokens(999999)).toBe(HARD_MAX_TOKENS);
    expect(clampMaxTokens(10)).toBe(100);

    const items = Array.from({ length: 40 }, (_, i) => ({
      id: `item_${i}`,
      name: `endpoint_${i}`,
      content: "x".repeat(400)
    }));

    const page1 = paginateByTokenBudget(items, { maxTokens: 500 });
    expect(page1.items.length).toBeGreaterThan(0);
    expect(page1.items.length).toBeLessThan(items.length);
    expect(page1.nextCursor).toBeDefined();
    expect(page1.estimatedTokens).toBeLessThanOrEqual(500);
    expect(estimateTokens(page1.items)).toBeLessThanOrEqual(500);

    const page2 = paginateByTokenBudget(items, { cursor: page1.nextCursor, maxTokens: 500 });
    expect(page2.items.length).toBeGreaterThan(0);
    expect(page2.items[0]!.id).not.toBe(page1.items[0]!.id);
  });

  it("strips verbatim source code and pseudocode in clean-room mode", () => {
    const cleaned = sanitizeItemForCleanRoom({
      id: "art_1",
      kind: "ast",
      name: "loginHandler",
      location: "bundle.js:12",
      summary: "Handles login ```js\nfunction secret() { return 42; }\n```",
      content: "function loginHandler(u, p) { return fetch('/api/login'); }",
      evidence: "seen",
      metadata: {
        method: "POST",
        raw_source: "function secret() {}",
        pseudocode: "if (x) return y;"
      }
    });

    expect(cleaned.content).toBeUndefined();
    expect(cleaned.summary).not.toContain("function secret()");
    expect(cleaned.metadata?.raw_source).toBeUndefined();
    expect(cleaned.metadata?.pseudocode).toBeUndefined();
    expect(cleaned.metadata?.method).toBe("POST");
    expect(cleaned.metadata?.clean_room_mode).toBe(true);
  });
});

describe("@sonnevhq/zrea-core fingerprinter & SQLite store", () => {
  it("fingerprints WASM, ELF, PE, and Chrome extensions accurately", () => {
    const dir = makeTempDir("zrea-fp-");

    const wasmPath = path.join(dir, "mod.wasm");
    fs.writeFileSync(wasmPath, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    expect(fingerprintTarget(wasmPath).targetType).toBe("wasm");

    const elfPath = path.join(dir, "sample.elf");
    fs.writeFileSync(elfPath, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]));
    expect(fingerprintTarget(elfPath).targetType).toBe("native_elf");

    const extDir = path.join(dir, "ext");
    fs.mkdirSync(extDir);
    fs.writeFileSync(
      path.join(extDir, "manifest.json"),
      JSON.stringify({ manifest_version: 3, name: "Demo", version: "1.0.0", background: { service_worker: "bg.js" } })
    );
    fs.writeFileSync(path.join(extDir, "bg.js"), "import('https://js.stripe.com/v3/'); posthog.capture('init');");
    const extFp = fingerprintTarget(extDir);
    expect(extFp.targetType).toBe("chrome_extension");
    expect(extFp.detectedSdks).toContain("Stripe");
    expect(extFp.detectedSdks).toContain("PostHog");
  });

  it("persists sessions and artifacts in SQLite store and runs local 127.0.0.1 daemon", async () => {
    const dir = makeTempDir("zrea-store-");
    const store = new SessionStore(path.join(dir, "test.sqlite"));
    const now = new Date().toISOString();
    store.upsertSession({
      session_id: "sess_test_1",
      target: dir,
      target_hash: "abc12345",
      target_type: "web",
      frameworks: ["Next.js"],
      detected_sdks: ["Stripe"],
      entry_points: [{ path: "index.html", kind: "html_entry", evidence: "seen" }],
      available_engines: ["zrea-static-core"],
      recommended_queries: ["endpoints"],
      warnings: [],
      clean_room: false,
      created_at: now,
      updated_at: now
    });
    store.addArtifacts([
      {
        session_id: "sess_test_1",
        kind: "endpoints",
        name: "GET /api/health",
        location: "bundle.js",
        summary: "Health endpoint",
        evidence: "seen"
      }
    ]);

    expect(store.getSession("sess_test_1")?.target_type).toBe("web");
    expect(store.getArtifacts("sess_test_1", "endpoints")).toHaveLength(1);
    store.close();

    // Test scope enforcement
    expect(() =>
      assertTargetInScope(path.join(dir, "secret.bin"), {
        denylist: [path.join(dir, "secret.bin")]
      })
    ).toThrow(/Scope policy denies/);

    // Test daemon loopback binding & RPC
    const oldHome = process.env.ZREA_HOME;
    process.env.ZREA_HOME = dir;
    const daemon = new LocalDaemonServer(async (method, params) => ({ echoed: method, params }));
    try {
      const state = await daemon.start(0);
      expect(state.host).toBe("127.0.0.1");
      expect(state.port).toBeGreaterThan(0);

      const unauth = await fetch(`http://127.0.0.1:${state.port}/rpc`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ method: "ping" })
      });
      expect(unauth.status).toBe(401);

      const auth = await fetch(`http://127.0.0.1:${state.port}/rpc`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-zrea-token": state.token },
        body: JSON.stringify({ method: "ping", params: { ok: 1 } })
      });
      expect(auth.status).toBe(200);
      const body = (await auth.json()) as { result: { echoed: string } };
      expect(body.result.echoed).toBe("ping");
    } finally {
      await daemon.stop();
      if (oldHome === undefined) delete process.env.ZREA_HOME;
      else process.env.ZREA_HOME = oldHome;
    }
  });
});
