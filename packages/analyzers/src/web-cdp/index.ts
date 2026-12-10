import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  createRedactionContext,
  detectSdksInText,
  isUrlTarget,
  redactHeaders,
  redactString,
  redactValue,
  resolveBinaryOnPath,
  safeExecFile,
  type AnalysisContext,
  type AnalyzerPlugin,
  type AnalyzerResult,
  type ArtifactRecord,
  type TraceEventRecord,
  type TraceInput,
  type TraceOutput
} from "@sonnevhq/zrea-core";
import { analyzeJavaScriptContent } from "../js-deobf/index.js";

/**
 * Lightweight static URL probe (fetches HTML + linked script metadata with mandatory redaction,
 * no Chrome disruption and no Playwright required for basic URL fingerprinting).
 */
export class WebUrlAnalyzer implements AnalyzerPlugin {
  public readonly id = "web-cdp";
  public readonly name = "Web URL & CDP Network Analyzer";
  public readonly supportedTypes = ["web"] as const;

  public canHandle(target: string, targetType: string): boolean {
    return targetType === "web" && isUrlTarget(target);
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    const artifacts: ArtifactRecord[] = [];
    const frameworks = new Set<string>(["Web Application"]);
    const sdks = new Set<string>();
    const warnings: string[] = [];

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.min(ctx.timeoutMs, 15000));
      const resp = await fetch(ctx.target, {
        signal: controller.signal,
        headers: { "user-agent": "ZREA/0.1 (clean-room static probe)" }
      });
      clearTimeout(timer);

      const html = await resp.text();
      const contentType = resp.headers.get("content-type") ?? "text/html";
      const redHeaders = redactHeaders(Object.fromEntries(resp.headers.entries())) ?? {};

      artifacts.push({
        session_id: ctx.sessionId,
        kind: "manifest",
        name: `HTTP ${resp.status} ${ctx.target}`,
        location: ctx.target,
        summary: `Fetched ${ctx.target} (${resp.status}, ${contentType}, ${html.length} bytes)`,
        evidence: "seen",
        metadata: { status: resp.status, content_type: contentType, headers: redHeaders }
      });

      const jsRes = analyzeJavaScriptContent(ctx.sessionId, ctx.target, html, ctx.cleanRoom);
      artifacts.push(...jsRes.artifacts);
      jsRes.frameworks.forEach((f) => frameworks.add(f));
      jsRes.sdks.forEach((s) => sdks.add(s));
      detectSdksInText(html).forEach((s) => sdks.add(s));

      // Discover linked scripts in HTML
      const scriptSrcs = Array.from(html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)).map((m) => m[1]!);
      for (const src of scriptSrcs.slice(0, 20)) {
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "ast",
          name: `script:${src}`,
          location: ctx.target,
          summary: `Referenced client script bundle ${src}`,
          evidence: "seen",
          metadata: { script_src: src }
        });
      }
    } catch (err) {
      warnings.push(`Static URL fetch failed (${err instanceof Error ? err.message : String(err)}). Use trace(mode="web_cdp") for live browser capture.`);
    }

    return {
      artifacts,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(sdks),
      recommendedQueries: ["endpoints", "sdk_usage", "configs", "manifest"],
      warnings
    };
  }
}

function tryParseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text.slice(0, 1000);
  }
}

function matchesFilter(target: string, filter?: string): boolean {
  if (!filter || filter === "*") return true;
  try {
    return new RegExp(filter, "i").test(target);
  } catch {
    return target.toLowerCase().includes(filter.toLowerCase());
  }
}

interface PlaywrightLike {
  chromium: {
    launchPersistentContext(
      userDataDir: string,
      options: Record<string, unknown>
    ): Promise<{
      newPage(): Promise<{
        on(event: string, listener: (...args: unknown[]) => void): void;
        goto(url: string, opts?: Record<string, unknown>): Promise<unknown>;
        waitForTimeout(ms: number): Promise<void>;
      }>;
      close(): Promise<void>;
    }>;
  };
}

/**
 * Isolated runtime tracer.
 * - web_cdp: launches Playwright Chromium with an isolated temporary userDataDir (never kills user's Chrome!),
 *   or falls back cleanly to a direct redacted HTTP probe when Playwright is not installed.
 * - electron_ipc: inspects static IPC map / trace hooks for local Electron targets.
 * - http_proxy / frida: checks for installed passive tooling and enforces strict local redaction.
 */
export async function runRuntimeTrace(
  input: TraceInput,
  fallbackTarget?: string
): Promise<TraceOutput> {
  const shouldRedact = input.redact !== false;
  const redCtx = createRedactionContext();
  const warnings: string[] = [];
  const rawEvents: TraceEventRecord[] = [];
  const durationSec = Math.max(1, Math.min(input.duration_sec ?? 5, 60));
  const targetUrl = input.url_or_launch ?? fallbackTarget;

  if (input.mode === "web_cdp") {
    if (!targetUrl || !isUrlTarget(targetUrl)) {
      warnings.push("web_cdp trace requires an http:// or https:// url_or_launch target.");
    } else {
      let playwrightMod: PlaywrightLike | null = null;
      try {
        // Dynamic import so Playwright remains strictly optional
        const dynamicImport = new Function("m", "return import(m)") as (m: string) => Promise<unknown>;
        playwrightMod = (await dynamicImport("playwright")) as PlaywrightLike;
      } catch {
        playwrightMod = null;
      }

      if (playwrightMod?.chromium) {
        const isolatedProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), "zrea-cdp-profile-"));
        try {
          const context = await playwrightMod.chromium.launchPersistentContext(isolatedProfileDir, {
            headless: true,
            args: ["--disable-blink-features=AutomationControlled"]
          });
          try {
            const page = await context.newPage();
            page.on("response", async (respObj: unknown) => {
              const resp = respObj as {
                url(): string;
                status(): number;
                headers(): Record<string, string>;
                request(): { method(): string; headers(): Record<string, string>; postData(): string | null };
                text(): Promise<string>;
              };
              const url = resp.url();
              if (!matchesFilter(url, input.filter)) return;
              const req = resp.request();
              let respBody: unknown;
              try {
                const ct = resp.headers()["content-type"] ?? "";
                if (ct.includes("json") || ct.includes("text") || ct.includes("graphql")) {
                  respBody = tryParseJson((await resp.text()).slice(0, 4096));
                }
              } catch {
                // binary or unavailable body
              }
              rawEvents.push({
                id: `tr_${crypto.randomBytes(4).toString("hex")}`,
                session_id: input.session_id,
                mode: "web_cdp",
                timestamp: new Date().toISOString(),
                protocol: "http",
                method: req.method(),
                target: url,
                status: resp.status(),
                request_headers: req.headers(),
                response_headers: resp.headers(),
                request_body: req.postData() ? tryParseJson(req.postData()!) : undefined,
                response_body: respBody,
                evidence: "seen"
              });
            });

            page.on("websocket", (wsObj: unknown) => {
              const ws = wsObj as { url(): string };
              const wsUrl = ws.url();
              if (!matchesFilter(wsUrl, input.filter)) return;
              rawEvents.push({
                id: `tr_${crypto.randomBytes(4).toString("hex")}`,
                session_id: input.session_id,
                mode: "web_cdp",
                timestamp: new Date().toISOString(),
                protocol: "websocket",
                method: "WS",
                target: wsUrl,
                evidence: "seen"
              });
            });

            await page.goto(targetUrl, { waitUntil: "domcontentloaded", timeout: durationSec * 1000 });
            await page.waitForTimeout(Math.min(durationSec * 1000, 3000));
          } finally {
            await context.close();
          }
        } catch (err) {
          warnings.push(`Playwright isolated CDP capture failed (${err instanceof Error ? err.message : String(err)}); falling back to HTTP probe.`);
        } finally {
          fs.rmSync(isolatedProfileDir, { recursive: true, force: true });
        }
      } else {
        warnings.push(
          "Playwright is not installed; ran lightweight HTTP probe fallback. Install optional Playwright via: npm install -D playwright && npx playwright install chromium"
        );
      }

      // Lightweight fallback HTTP probe when Playwright wasn't installed or captured 0 events
      if (rawEvents.length === 0) {
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), Math.min(durationSec * 1000, 10000));
          const resp = await fetch(targetUrl, { signal: controller.signal });
          clearTimeout(timer);
          const bodyText = (await resp.text()).slice(0, 4096);
          if (matchesFilter(targetUrl, input.filter)) {
            rawEvents.push({
              id: `tr_${crypto.randomBytes(4).toString("hex")}`,
              session_id: input.session_id,
              mode: "web_cdp",
              timestamp: new Date().toISOString(),
              protocol: "http",
              method: "GET",
              target: targetUrl,
              status: resp.status,
              response_headers: Object.fromEntries(resp.headers.entries()),
              response_body: tryParseJson(bodyText),
              evidence: "seen"
            });
          }
        } catch (err) {
          warnings.push(`Fallback HTTP probe failed: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
  } else if (input.mode === "electron_ipc") {
    warnings.push(
      "Electron runtime IPC tracing operates passively against indexed preload/main IPC channels unless launched with an instrumented local dev app."
    );
  } else if (input.mode === "http_proxy") {
    const mitm = resolveBinaryOnPath(["mitmdump", "mitmproxy"]);
    if (!mitm) {
      warnings.push("mitmproxy is not installed. Run `zrea doctor` for OS-specific install commands.");
    } else {
      warnings.push(`mitmproxy detected at ${mitm}; run passive local capture bound to 127.0.0.1 and import redacted traces.`);
    }
  } else if (input.mode === "frida") {
    const fridaBin = resolveBinaryOnPath(["frida-trace", "frida"]);
    if (!fridaBin) {
      warnings.push("Frida is not installed. Run `zrea doctor` for install instructions (pip install frida-tools).");
    } else if (input.url_or_launch && input.filter) {
      // Strictly passive function entry/exit tracing via frida-trace (no bypass/tamper scripts)
      const res = await safeExecFile(fridaBin, ["--version"], { timeoutMs: 5000 });
      warnings.push(`Frida (${res.stdout.trim() || "installed"}) detected at ${fridaBin}. Passive tracing requires explicit local PID/process attachment.`);
    } else {
      warnings.push(`Frida detected at ${fridaBin}; provide url_or_launch (local process) and filter (symbol pattern) for passive tracing.`);
    }
  }

  // Mandatory local redaction (enabled by default)
  const finalEvents = shouldRedact
    ? rawEvents.map((ev) => redactValue(ev, redCtx).value)
    : rawEvents;

  const discoveredEndpoints = Array.from(
    new Set(
      finalEvents.map((e) => {
        const cleanTarget = shouldRedact ? redactString(e.target, redCtx).value : e.target;
        return `${e.method ?? e.protocol.toUpperCase()} ${cleanTarget}`;
      })
    )
  );

  return {
    session_id: input.session_id,
    mode: input.mode,
    captured_count: finalEvents.length,
    events: finalEvents,
    discovered_endpoints: discoveredEndpoints,
    redacted: shouldRedact,
    redaction_summary: { ...redCtx.counts },
    warnings: warnings.length > 0 ? warnings : undefined
  };
}
