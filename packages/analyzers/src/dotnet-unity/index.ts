import fs from "node:fs";
import path from "node:path";
import {
  redactString,
  resolveBinaryOnPath,
  safeExecFile,
  type AnalysisContext,
  type AnalyzerPlugin,
  type AnalyzerResult,
  type ArtifactRecord,
  type EntryPoint
} from "@sonnevhq/zrea-core";

function extractAsciiTokens(buf: Buffer, minLen = 5, maxCount = 200): string[] {
  const results: string[] = [];
  const seen = new Set<string>();
  let start = -1;
  const limit = Math.min(buf.length, 2 * 1024 * 1024);

  for (let i = 0; i <= limit; i++) {
    const b = i < limit ? buf[i]! : 0;
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      if (i - start >= minLen) {
        const s = buf.subarray(start, i).toString("ascii");
        if (!seen.has(s)) {
          seen.add(s);
          results.push(s);
          if (results.length >= maxCount) break;
        }
      }
      start = -1;
    }
  }
  return results;
}

export class DotNetUnityAnalyzer implements AnalyzerPlugin {
  public readonly id = "dotnet-unity";
  public readonly name = ".NET CLR & Unity IL2CPP Fast Metadata Analyzer";
  public readonly supportedTypes = ["dotnet", "unity_il2cpp"] as const;

  public canHandle(_target: string, targetType: string): boolean {
    return targetType === "dotnet" || targetType === "unity_il2cpp";
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    const abs = path.resolve(ctx.target);
    const artifacts: ArtifactRecord[] = [];
    const frameworks = new Set<string>();
    const entryPoints: EntryPoint[] = [];
    const warnings: string[] = [];

    const stat = fs.statSync(abs);
    const candidateFiles: string[] = [];
    if (stat.isFile()) {
      candidateFiles.push(abs);
    } else {
      for (const entry of fs.readdirSync(abs)) {
        const full = path.join(abs, entry);
        if (fs.statSync(full).isFile() && /\.(dll|exe|dat|json)$/i.test(entry)) {
          candidateFiles.push(full);
        }
      }
    }

    for (const file of candidateFiles.slice(0, 12)) {
      const base = path.basename(file);
      const buf = fs.readFileSync(file);

      // Unity global-metadata.dat magic 0xFAB11BAF
      if (base.toLowerCase() === "global-metadata.dat" || (buf.length >= 8 && buf.readUInt32LE(0) === 0xfab11baf)) {
        frameworks.add("Unity IL2CPP");
        const version = buf.length >= 8 ? buf.readUInt32LE(4) : 0;
        entryPoints.push({ path: base, kind: "il2cpp_metadata", evidence: "seen" });
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "manifest",
          name: "Unity global-metadata.dat",
          location: base,
          summary: `Unity IL2CPP metadata v${version} (${buf.length} bytes)`,
          evidence: "seen",
          metadata: { il2cpp_version: version, size_bytes: buf.length }
        });

        const tokens = extractAsciiTokens(buf, 5, 160);
        const typeLike = tokens.filter((t) => /^[A-Z][A-Za-z0-9_.]+\.[A-Z][A-Za-z0-9_]+$/.test(t) || /^[A-Z][A-Za-z0-9_]{3,60}$/.test(t));
        for (const sym of typeLike.slice(0, 60)) {
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "symbols",
            name: sym,
            location: base,
            summary: `IL2CPP metadata symbol "${sym}"`,
            evidence: "seen"
          });
        }
        continue;
      }

      if (base.toLowerCase().endsWith(".dll") || base.toLowerCase().endsWith(".exe")) {
        frameworks.add(ctx.targetType === "unity_il2cpp" ? "Unity IL2CPP" : ".NET Assembly");
        entryPoints.push({ path: base, kind: "dotnet_assembly", evidence: "seen" });

        const tokens = extractAsciiTokens(buf, 5, 220);
        const namespaces = tokens.filter((t) => /^(?:System|Microsoft|UnityEngine|[A-Z][A-Za-z0-9]+)\.[A-Z][A-Za-z0-9_.]+$/.test(t));
        const urls = tokens.filter((t) => /^https?:\/\//i.test(t));

        artifacts.push({
          session_id: ctx.sessionId,
          kind: "manifest",
          name: base,
          location: base,
          summary: `.NET/CLR binary ${base} (${buf.length} bytes, ${namespaces.length} namespace/type refs)`,
          evidence: "seen",
          metadata: { size_bytes: buf.length, namespace_count: namespaces.length }
        });

        for (const ns of namespaces.slice(0, 80)) {
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "symbols",
            name: ns,
            location: base,
            summary: `.NET type/namespace reference "${ns}"`,
            evidence: "seen"
          });
        }

        for (const u of urls.slice(0, 20)) {
          const clean = redactString(u).value;
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "endpoints",
            name: `GET ${clean}`,
            location: base,
            summary: `Endpoint literal found in ${base}: ${clean}`,
            evidence: "inferred",
            metadata: { protocol: "rest", method: "GET", path: clean }
          });
        }
      }
    }

    // Optional external tools (ilspycmd / Il2CppDumper / Cpp2IL)
    if (ctx.targetType === "dotnet") {
      const ilspy = resolveBinaryOnPath(["ilspycmd"]);
      if (ilspy && stat.isFile() && !ctx.cleanRoom) {
        const res = await safeExecFile(ilspy, ["-l", "class", abs], { timeoutMs: Math.min(ctx.timeoutMs, 20000) });
        if (res.exitCode === 0 && res.stdout.trim()) {
          const lines = res.stdout.split(/\r?\n/).filter(Boolean).slice(0, 80);
          for (const line of lines) {
            artifacts.push({
              session_id: ctx.sessionId,
              kind: "decompile",
              name: line.trim(),
              location: path.basename(abs),
              summary: `ILSpy class symbol: ${line.trim()}`,
              evidence: "seen"
            });
          }
        }
      } else if (!ilspy) {
        warnings.push("Optional `ilspycmd` not found; used fast built-in CLR metadata scanner. Install via: dotnet tool install -g ilspycmd");
      }
    } else if (ctx.targetType === "unity_il2cpp") {
      const dumper = resolveBinaryOnPath(["Il2CppDumper", "Cpp2IL"]);
      if (!dumper) {
        warnings.push("Optional `Il2CppDumper`/`Cpp2IL` not found; extracted fast metadata headers/strings directly without invoking Ghidra.");
      }
    }

    return {
      artifacts,
      frameworks: Array.from(frameworks),
      entryPoints,
      recommendedQueries: ["manifest", "symbols", "endpoints", "strings"],
      warnings
    };
  }
}
