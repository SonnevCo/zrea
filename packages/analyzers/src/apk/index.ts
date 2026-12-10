import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import {
  detectSdksInText,
  redactString,
  resolveBinaryOnPath,
  safeExecFile,
  type AnalysisContext,
  type AnalyzerPlugin,
  type AnalyzerResult,
  type ArtifactRecord,
  type EntryPoint
} from "@sonnevhq/zrea-core";

interface ZipEntryInfo {
  name: string;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

/**
 * Pure-Node lightweight ZIP central-directory reader for APK/AAB archives (zero native dependencies).
 */
export function readZipEntries(filePath: string): { entries: ZipEntryInfo[]; buffer: Buffer } {
  const buf = fs.readFileSync(filePath);
  const entries: ZipEntryInfo[] = [];

  // Scan Central Directory headers (PK\x01\x02)
  let pos = 0;
  while (pos + 46 <= buf.length && entries.length < 2000) {
    const idx = buf.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]), pos);
    if (idx === -1 || idx + 46 > buf.length) break;
    const compressionMethod = buf.readUInt16LE(idx + 10);
    const compressedSize = buf.readUInt32LE(idx + 20);
    const uncompressedSize = buf.readUInt32LE(idx + 24);
    const nameLen = buf.readUInt16LE(idx + 28);
    const extraLen = buf.readUInt16LE(idx + 30);
    const commentLen = buf.readUInt16LE(idx + 32);
    const localHeaderOffset = buf.readUInt32LE(idx + 42);
    if (idx + 46 + nameLen <= buf.length) {
      const name = buf.subarray(idx + 46, idx + 46 + nameLen).toString("utf8");
      entries.push({ name, compressionMethod, compressedSize, uncompressedSize, localHeaderOffset });
    }
    pos = idx + 46 + nameLen + extraLen + commentLen;
  }

  return { entries, buffer: buf };
}

function extractZipEntry(buffer: Buffer, entry: ZipEntryInfo): Buffer | null {
  const off = entry.localHeaderOffset;
  if (off + 30 > buffer.length) return null;
  if (buffer.readUInt32LE(off) !== 0x04034b50) return null;
  const nameLen = buffer.readUInt16LE(off + 26);
  const extraLen = buffer.readUInt16LE(off + 28);
  const dataStart = off + 30 + nameLen + extraLen;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > buffer.length) return null;
  const raw = buffer.subarray(dataStart, dataEnd);
  if (entry.compressionMethod === 0) return raw;
  if (entry.compressionMethod === 8) {
    try {
      return zlib.inflateRawSync(raw);
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Extracts readable strings from both plain XML and Android Binary XML (AXML UTF-16LE / UTF-8 string pool).
 */
function extractAndroidManifestStrings(buf: Buffer): {
  permissions: string[];
  components: string[];
  packageName?: string;
  urls: string[];
} {
  const asciiText = buf.toString("latin1");
  const utf16Text = buf.toString("utf16le");
  const combined = `${asciiText}\n${utf16Text}`;

  const permMatches = combined.match(/android\.permission\.[A-Z0-9_]+/g) ?? [];
  const permissions = Array.from(new Set(permMatches)).sort();

  const compMatches = combined.match(/\b(?:[a-z][a-z0-9_]*\.){2,}[A-Z][A-Za-z0-9_$]*(?:Activity|Service|Receiver|Provider)\b/g) ?? [];
  const components = Array.from(new Set(compMatches)).sort();

  const pkgMatch = /package=["']([a-z][a-z0-9_.]+\.[a-z0-9_]+)["']/i.exec(combined) ??
    /\b((?:com|org|io|net|app)\.[a-z0-9_]+(?:\.[a-z0-9_]+)+)\b/.exec(combined);
  const packageName = pkgMatch?.[1];

  const urls = Array.from(new Set(combined.match(/https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=-]{6,160}/g) ?? []));

  return { permissions, components, packageName, urls };
}

export class ApkAnalyzer implements AnalyzerPlugin {
  public readonly id = "apk";
  public readonly name = "Android APK / Mobile Framework Analyzer";
  public readonly supportedTypes = ["android_apk", "flutter"] as const;

  public canHandle(target: string, targetType: string): boolean {
    return targetType === "android_apk" || target.toLowerCase().endsWith(".apk") || target.toLowerCase().endsWith(".aab");
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    const abs = path.resolve(ctx.target);
    const artifacts: ArtifactRecord[] = [];
    const frameworks = new Set<string>(["Android"]);
    const sdks = new Set<string>();
    const entryPoints: EntryPoint[] = [];
    const warnings: string[] = [];

    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      warnings.push("APK analyzer requires an .apk or .aab file target.");
      return { artifacts, frameworks: Array.from(frameworks), warnings };
    }

    const { entries, buffer } = readZipEntries(abs);
    const entryNames = entries.map((e) => e.name);

    // Detect cross-platform mobile stacks & JNI native libraries
    const jniLibs = entryNames.filter((n) => n.startsWith("lib/") && n.endsWith(".so"));
    const hasHermes = entryNames.some((n) => n.includes("libhermes.so") || n.includes("index.android.bundle"));
    const hasFlutter = entryNames.some((n) => n.includes("libflutter.so") || n.includes("libapp.so") || n.includes("flutter_assets/"));
    const hasCapacitor = entryNames.some((n) => n.includes("capacitor.config") || n.includes("assets/public/"));
    const hasUnity = entryNames.some((n) => n.includes("libil2cpp.so") || n.includes("global-metadata.dat"));

    if (hasHermes) frameworks.add("React Native (Hermes)");
    if (hasFlutter) frameworks.add("Flutter");
    if (hasCapacitor) frameworks.add("Capacitor");
    if (hasUnity) frameworks.add("Unity IL2CPP");
    if (jniLibs.length > 0) frameworks.add(`JNI (${jniLibs.length} native libs)`);

    // Parse AndroidManifest.xml
    const manifestEntry = entries.find((e) => e.name === "AndroidManifest.xml");
    if (manifestEntry) {
      const mfBuf = extractZipEntry(buffer, manifestEntry);
      if (mfBuf) {
        const parsed = extractAndroidManifestStrings(mfBuf);
        entryPoints.push({ path: "AndroidManifest.xml", kind: "android_manifest", evidence: "seen" });
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "manifest",
          name: parsed.packageName ?? path.basename(abs),
          location: "AndroidManifest.xml",
          summary: `APK manifest: package=${parsed.packageName ?? "unknown"}, permissions=${parsed.permissions.length}, components=${parsed.components.length}, jni_libs=${jniLibs.length}`,
          evidence: "seen",
          metadata: {
            package_name: parsed.packageName,
            permissions: parsed.permissions,
            components: parsed.components,
            frameworks: Array.from(frameworks),
            jni_libs: jniLibs.slice(0, 30)
          }
        });

        for (const perm of parsed.permissions) {
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "configs",
            name: `permission:${perm}`,
            location: "AndroidManifest.xml",
            summary: `Android permission ${perm}`,
            evidence: "seen",
            metadata: { config_type: "permission", permission: perm }
          });
        }

        for (const comp of parsed.components) {
          artifacts.push({
            session_id: ctx.sessionId,
            kind: "symbols",
            name: comp,
            location: "AndroidManifest.xml",
            summary: `Declared Android component ${comp}`,
            evidence: "seen",
            metadata: { component_type: "android_component" }
          });
        }
      }
    }

    // Inspect DEX headers & high-signal strings/URLs/SDKs
    const dexEntries = entries.filter((e) => e.name.endsWith(".dex"));
    for (const dex of dexEntries.slice(0, 4)) {
      const dexBuf = extractZipEntry(buffer, dex);
      if (!dexBuf) continue;
      entryPoints.push({ path: dex.name, kind: "android_dex", evidence: "seen" });
      const dexText = dexBuf.subarray(0, Math.min(dexBuf.length, 512 * 1024)).toString("latin1");
      for (const sdk of detectSdksInText(dexText)) {
        sdks.add(sdk);
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "sdk_usage",
          name: sdk,
          location: dex.name,
          summary: `SDK "${sdk}" signature found in ${dex.name}`,
          evidence: "seen"
        });
      }
      const urls = Array.from(new Set(dexText.match(/https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=-]{6,160}/g) ?? [])).slice(0, 30);
      for (const rawUrl of urls) {
        const cleanUrl = redactString(rawUrl).value;
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "endpoints",
          name: `GET ${cleanUrl}`,
          location: dex.name,
          summary: `URL observed in ${dex.name}: ${cleanUrl}`,
          evidence: "inferred",
          metadata: { protocol: "rest", method: "GET", path: cleanUrl }
        });
      }
    }

    // Record JNI native libraries
    for (const lib of jniLibs.slice(0, 25)) {
      artifacts.push({
        session_id: ctx.sessionId,
        kind: "symbols",
        name: path.basename(lib),
        location: lib,
        summary: `Bundled JNI native library ${lib}`,
        evidence: "seen",
        metadata: { jni_path: lib }
      });
    }

    // Optional external jadx check (lazyâ€”never fails if missing)
    const jadxBin = resolveBinaryOnPath(["jadx"]);
    if (!jadxBin) {
      warnings.push("Optional `jadx` decompiler not found on PATH; used built-in fast APK manifest/DEX triage. Run `zrea doctor` for install command.");
    } else {
      const ver = await safeExecFile(jadxBin, ["--version"], { timeoutMs: 5000 });
      artifacts.push({
        session_id: ctx.sessionId,
        kind: "configs",
        name: "engine:jadx",
        location: jadxBin,
        summary: `jadx ${ver.stdout.trim()} available for on-demand DEX decompilation`,
        evidence: "seen"
      });
    }

    return {
      artifacts,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(sdks),
      entryPoints,
      recommendedQueries: ["manifest", "configs", "endpoints", "symbols", "sdk_usage"],
      warnings
    };
  }
}
