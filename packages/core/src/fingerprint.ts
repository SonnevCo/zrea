import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { EntryPoint, TargetType } from "./types.js";
import { isUrlTarget } from "./scope.js";

export interface FingerprintResult {
  targetType: TargetType;
  targetHash: string;
  frameworks: string[];
  detectedSdks: string[];
  entryPoints: EntryPoint[];
  warnings: string[];
}

interface SdkSignature {
  name: string;
  patterns: RegExp[];
}

export const SDK_SIGNATURES: SdkSignature[] = [
  { name: "Stripe", patterns: [/js\.stripe\.com/i, /\bStripe\s*\(/, /\bstripe-js\b/i, /\bpk_(?:live|test)_/] },
  { name: "Supabase", patterns: [/supabase\.co/i, /\bcreateClient\s*\([^)]*supabase/i, /@supabase\/supabase-js/i] },
  { name: "Auth0", patterns: [/\.auth0\.com/i, /@auth0\/auth0/i, /\bAuth0Provider\b/] },
  { name: "PostHog", patterns: [/posthog\.com/i, /\bposthog\.capture\b/i, /posthog-js/i] },
  { name: "Sentry", patterns: [/sentry\.io/i, /@sentry\//i, /\bSentry\.init\b/] },
  { name: "Firebase", patterns: [/firebaseapp\.com/i, /firebaseio\.com/i, /\binitializeApp\b.*firebase/i, /@firebase\//i] },
  { name: "Segment", patterns: [/cdn\.segment\.com/i, /analytics\.track\b/i, /@segment\/analytics/i] },
  { name: "Clerk", patterns: [/clerk\.accounts\.dev/i, /@clerk\//i, /\bClerkProvider\b/] },
  { name: "Mixpanel", patterns: [/api\.mixpanel\.com/i, /\bmixpanel\.track\b/i] },
  { name: "Amplitude", patterns: [/api\.amplitude\.com/i, /@amplitude\/analytics/i] },
  { name: "LaunchDarkly", patterns: [/launchdarkly\.com/i, /\bLDClient\b/, /launchdarkly-js/i] },
  { name: "Statsig", patterns: [/statsigapi\.net/i, /\bStatsig\.checkGate\b/i] },
  { name: "Datadog", patterns: [/datadoghq\.com/i, /@datadog\/browser-rum/i] },
  { name: "Intercom", patterns: [/widget\.intercom\.io/i, /\bIntercom\s*\(/] },
  { name: "OpenAI", patterns: [/api\.openai\.com/i, /\bnew\s+OpenAI\b/] },
  { name: "Anthropic", patterns: [/api\.anthropic\.com/i, /@anthropic-ai\/sdk/i] },
  { name: "Paddle", patterns: [/cdn\.paddle\.com/i, /\bPaddle\.Setup\b/i] },
  { name: "Cloudflare", patterns: [/challenges\.cloudflare\.com/i, /cloudflareinsights\.com/i] }
];

export function detectSdksInText(text: string): string[] {
  const found = new Set<string>();
  for (const sig of SDK_SIGNATURES) {
    if (sig.patterns.some((re) => re.test(text))) {
      found.add(sig.name);
    }
  }
  return Array.from(found).sort();
}

export function readMagicBytes(filePath: string, length = 512): Buffer {
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.alloc(length);
    const bytesRead = fs.readSync(fd, buf, 0, length, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Inspects PE optional header DataDirectory[14] (COM Descriptor / CLR header) to distinguish .NET assemblies from native PE.
 */
export function isDotNetPE(filePath: string): boolean {
  try {
    const stat = fs.statSync(filePath);
    if (stat.size < 256) return false;
    const maxRead = Math.min(stat.size, 4096);
    const buf = readMagicBytes(filePath, maxRead);
    if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) return false;
    const peOffset = buf.readUInt32LE(0x3c);
    if (peOffset + 24 > buf.length) return false;
    if (
      buf[peOffset] !== 0x50 ||
      buf[peOffset + 1] !== 0x45 ||
      buf[peOffset + 2] !== 0x00 ||
      buf[peOffset + 3] !== 0x00
    ) {
      return false;
    }
    const optHeaderOffset = peOffset + 24;
    if (optHeaderOffset + 2 > buf.length) return false;
    const magic = buf.readUInt16LE(optHeaderOffset);
    // PE32 (0x10b): DataDirectory starts at +96; PE32+ (0x20b): DataDirectory starts at +112
    const dataDirOffset = magic === 0x20b ? optHeaderOffset + 112 : magic === 0x10b ? optHeaderOffset + 96 : -1;
    if (dataDirOffset < 0) return false;
    // CLR Runtime Header is directory index 14 (14 * 8 = 112 bytes)
    const clrOffset = dataDirOffset + 14 * 8;
    if (clrOffset + 8 > buf.length) return false;
    const clrRva = buf.readUInt32LE(clrOffset);
    const clrSize = buf.readUInt32LE(clrOffset + 4);
    return clrRva !== 0 && clrSize > 0;
  } catch {
    return false;
  }
}

export function isAsarHeader(buf: Buffer): boolean {
  if (buf.length < 20) return false;
  // ASAR uses Chromium Pickle: [4B payloadSize=4][4B headerSize][4B payloadSize][4B stringLen]["{\"files\":..."]
  const firstVal = buf.readUInt32LE(0);
  if (firstVal !== 4) return false;
  const ascii = buf.subarray(16, Math.min(buf.length, 128)).toString("utf8");
  return ascii.startsWith('{"files":');
}

function zipContainsEntries(filePath: string): string[] {
  // Fast lightweight central-directory / local-header filename scan (works on APK/ZIP/JAR without external tools)
  const stat = fs.statSync(filePath);
  const readSize = Math.min(stat.size, 256 * 1024);
  const fd = fs.openSync(filePath, "r");
  const names: string[] = [];
  try {
    // Read tail for Central Directory entries (PK\x01\x02)
    const startOffset = Math.max(0, stat.size - readSize);
    const buf = Buffer.alloc(readSize);
    const bytesRead = fs.readSync(fd, buf, 0, readSize, startOffset);
    const view = buf.subarray(0, bytesRead);
    let pos = 0;
    while (pos + 46 <= view.length && names.length < 500) {
      const idx = view.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]), pos);
      if (idx === -1 || idx + 46 > view.length) break;
      const nameLen = view.readUInt16LE(idx + 28);
      const extraLen = view.readUInt16LE(idx + 30);
      const commentLen = view.readUInt16LE(idx + 32);
      if (idx + 46 + nameLen <= view.length) {
        names.push(view.subarray(idx + 46, idx + 46 + nameLen).toString("utf8"));
      }
      pos = idx + 46 + nameLen + extraLen + commentLen;
    }
    // Fallback to local headers PK\x03\x04 if central dir was larger than tail window
    if (names.length === 0) {
      const headBuf = Buffer.alloc(Math.min(stat.size, 64 * 1024));
      const headRead = fs.readSync(fd, headBuf, 0, headBuf.length, 0);
      const head = headBuf.subarray(0, headRead);
      let hpos = 0;
      while (hpos + 30 <= head.length && names.length < 200) {
        const idx = head.indexOf(Buffer.from([0x50, 0x4b, 0x03, 0x04]), hpos);
        if (idx === -1 || idx + 30 > head.length) break;
        const nameLen = head.readUInt16LE(idx + 26);
        if (idx + 30 + nameLen <= head.length) {
          names.push(head.subarray(idx + 30, idx + 30 + nameLen).toString("utf8"));
        }
        hpos = idx + 30 + Math.max(1, nameLen);
      }
    }
  } finally {
    fs.closeSync(fd);
  }
  return names;
}

export function computeTargetHash(target: string): string {
  const hash = crypto.createHash("sha256");
  if (isUrlTarget(target)) {
    hash.update(`url:${target}`);
    return hash.digest("hex").slice(0, 16);
  }
  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) {
    hash.update(`missing:${abs}`);
    return hash.digest("hex").slice(0, 16);
  }
  const stat = fs.statSync(abs);
  if (stat.isFile()) {
    hash.update(`file:${stat.size}:${Math.floor(stat.mtimeMs)}:`);
    const sampleSize = Math.min(stat.size, 256 * 1024);
    const fd = fs.openSync(abs, "r");
    try {
      const buf = Buffer.alloc(sampleSize);
      fs.readSync(fd, buf, 0, sampleSize, 0);
      hash.update(buf);
      if (stat.size > sampleSize) {
        const tail = Buffer.alloc(Math.min(65536, stat.size - sampleSize));
        fs.readSync(fd, tail, 0, tail.length, stat.size - tail.length);
        hash.update(tail);
      }
    } finally {
      fs.closeSync(fd);
    }
    return hash.digest("hex").slice(0, 16);
  }

  // Directory hash: deterministic sorted walk (bounded to 400 files for sub-second speed)
  const files: string[] = [];
  function walk(dir: string, depth: number): void {
    if (depth > 4 || files.length >= 400) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        files.push(full);
        if (files.length >= 400) break;
      }
    }
  }
  walk(abs, 0);
  hash.update(`dir:${files.length}:`);
  for (const f of files) {
    const rel = path.relative(abs, f).replace(/\\/g, "/");
    try {
      const st = fs.statSync(f);
      hash.update(`${rel}:${st.size}:${Math.floor(st.mtimeMs)};`);
    } catch {
      hash.update(`${rel}:err;`);
    }
  }
  return hash.digest("hex").slice(0, 16);
}

function sampleDirectoryTexts(dirPath: string, maxFiles = 25, maxBytesPerFile = 65536): { files: string[]; combinedText: string } {
  const allFiles: string[] = [];
  const chunks: string[] = [];

  function walk(dir: string, depth: number): void {
    if (depth > 4 || allFiles.length >= 300) return;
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
        allFiles.push(full);
      }
    }
  }
  walk(dirPath, 0);

  let sampled = 0;
  for (const file of allFiles) {
    if (sampled >= maxFiles) break;
    const ext = path.extname(file).toLowerCase();
    if ([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".html", ".htm", ".css", ".xml"].includes(ext)) {
      try {
        const fd = fs.openSync(file, "r");
        try {
          const buf = Buffer.alloc(maxBytesPerFile);
          const n = fs.readSync(fd, buf, 0, maxBytesPerFile, 0);
          chunks.push(buf.subarray(0, n).toString("utf8"));
          sampled++;
        } finally {
          fs.closeSync(fd);
        }
      } catch {
        // skip unreadable file
      }
    }
  }

  return { files: allFiles, combinedText: chunks.join("\n") };
}

export function fingerprintTarget(target: string): FingerprintResult {
  const targetHash = computeTargetHash(target);
  const frameworks = new Set<string>();
  const detectedSdks = new Set<string>();
  const entryPoints: EntryPoint[] = [];
  const warnings: string[] = [];

  if (isUrlTarget(target)) {
    frameworks.add("Web Application");
    entryPoints.push({ path: target, kind: "web_url", evidence: "seen" });
    return {
      targetType: "web",
      targetHash,
      frameworks: Array.from(frameworks),
      detectedSdks: [],
      entryPoints,
      warnings
    };
  }

  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) {
    throw new Error(`Target does not exist: ${abs}`);
  }

  const stat = fs.statSync(abs);

  // === SINGLE FILE FINGERPRINTING ===
  if (stat.isFile()) {
    const ext = path.extname(abs).toLowerCase();
    const base = path.basename(abs).toLowerCase();
    const magic = readMagicBytes(abs, 512);

    // 1. Electron ASAR archive
    if (ext === ".asar" || isAsarHeader(magic)) {
      frameworks.add("Electron");
      entryPoints.push({ path: abs, kind: "electron_asar", evidence: "seen" });
      return {
        targetType: "electron",
        targetHash,
        frameworks: Array.from(frameworks),
        detectedSdks: [],
        entryPoints,
        warnings
      };
    }

    // 2. WASM module (\x00asm)
    if (magic.length >= 4 && magic[0] === 0x00 && magic[1] === 0x61 && magic[2] === 0x73 && magic[3] === 0x6d) {
      frameworks.add("WebAssembly");
      entryPoints.push({ path: abs, kind: "wasm_module", evidence: "seen" });
      return {
        targetType: "wasm",
        targetHash,
        frameworks: Array.from(frameworks),
        detectedSdks: [],
        entryPoints,
        warnings
      };
    }

    // 3. ELF binary (\x7fELF)
    if (magic.length >= 4 && magic[0] === 0x7f && magic[1] === 0x45 && magic[2] === 0x4c && magic[3] === 0x46) {
      frameworks.add("ELF Native Binary");
      if (base.includes("il2cpp")) {
        frameworks.add("Unity IL2CPP");
        entryPoints.push({ path: abs, kind: "unity_il2cpp_so", evidence: "seen" });
        return {
          targetType: "unity_il2cpp",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: [],
          entryPoints,
          warnings
        };
      }
      if (base.includes("libflutter") || base.includes("libapp")) {
        frameworks.add("Flutter");
        entryPoints.push({ path: abs, kind: "flutter_aot", evidence: "seen" });
        return {
          targetType: "flutter",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: [],
          entryPoints,
          warnings
        };
      }
      entryPoints.push({ path: abs, kind: "elf_binary", evidence: "seen" });
      return {
        targetType: "native_elf",
        targetHash,
        frameworks: Array.from(frameworks),
        detectedSdks: [],
        entryPoints,
        warnings
      };
    }

    // 4. PE / MZ binary (.exe / .dll) — distinguish .NET vs Unity IL2CPP vs Native PE
    if (magic.length >= 2 && magic[0] === 0x4d && magic[1] === 0x5a) {
      if (base === "gameassembly.dll") {
        frameworks.add("Unity IL2CPP");
        entryPoints.push({ path: abs, kind: "unity_game_assembly", evidence: "seen" });
        return {
          targetType: "unity_il2cpp",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: [],
          entryPoints,
          warnings
        };
      }
      if (isDotNetPE(abs)) {
        frameworks.add(".NET Assembly (CLR)");
        entryPoints.push({ path: abs, kind: "dotnet_assembly", evidence: "seen" });
        return {
          targetType: "dotnet",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: [],
          entryPoints,
          warnings
        };
      }
      frameworks.add("PE Native Binary");
      entryPoints.push({ path: abs, kind: "pe_binary", evidence: "seen" });
      return {
        targetType: "native_pe",
        targetHash,
        frameworks: Array.from(frameworks),
        detectedSdks: [],
        entryPoints,
        warnings
      };
    }

    // 5. Mach-O binary (32/64/FAT)
    if (magic.length >= 4) {
      const m32 = magic.readUInt32BE(0);
      if (
        m32 === 0xfeedface ||
        m32 === 0xfeedfacf ||
        m32 === 0xcefaedfe ||
        m32 === 0xcffaedfe ||
        m32 === 0xcafebabe
      ) {
        frameworks.add(m32 === 0xcafebabe ? "Mach-O Universal (FAT)" : "Mach-O Native Binary");
        entryPoints.push({ path: abs, kind: "macho_binary", evidence: "seen" });
        return {
          targetType: "native_macho",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: [],
          entryPoints,
          warnings
        };
      }
    }

    // 6. ZIP-based archives (APK / AAB / CRX / Electron zip)
    if (magic.length >= 4 && magic[0] === 0x50 && magic[1] === 0x4b && magic[2] === 0x03 && magic[3] === 0x04) {
      const entries = zipContainsEntries(abs);
      const hasAndroidManifest = entries.some((e) => e === "AndroidManifest.xml" || e.endsWith("/AndroidManifest.xml"));
      const hasDex = entries.some((e) => e.endsWith(".dex"));
      if (ext === ".apk" || ext === ".aab" || hasAndroidManifest || hasDex) {
        frameworks.add("Android");
        if (entries.some((e) => e.includes("libflutter.so") || e.includes("libapp.so"))) {
          frameworks.add("Flutter");
        }
        if (entries.some((e) => e.includes("libhermes.so") || e.includes("index.android.bundle"))) {
          frameworks.add("React Native");
        }
        if (entries.some((e) => e.includes("libil2cpp.so"))) {
          frameworks.add("Unity IL2CPP");
        }
        if (entries.some((e) => e.includes("capacitor.config"))) {
          frameworks.add("Capacitor");
        }
        entryPoints.push({ path: "AndroidManifest.xml", kind: "android_manifest", evidence: hasAndroidManifest ? "seen" : "inferred" });
        return {
          targetType: "android_apk",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: [],
          entryPoints,
          warnings
        };
      }
      if (entries.some((e) => e === "manifest.json")) {
        frameworks.add("Chrome Extension");
        entryPoints.push({ path: "manifest.json", kind: "extension_manifest", evidence: "seen" });
        return {
          targetType: "chrome_extension",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: [],
          entryPoints,
          warnings
        };
      }
    }

    // 7. Unity global-metadata.dat
    if (base === "global-metadata.dat" || (magic.length >= 4 && magic.readUInt32LE(0) === 0xfab11baf)) {
      frameworks.add("Unity IL2CPP");
      entryPoints.push({ path: abs, kind: "il2cpp_metadata", evidence: "seen" });
      return {
        targetType: "unity_il2cpp",
        targetHash,
        frameworks: Array.from(frameworks),
        detectedSdks: [],
        entryPoints,
        warnings
      };
    }

    // 8. Firmware images (SquashFS 'hsqs'/'sqsh', uImage 0x27051956, Gzip 0x1f8b, PCAP 0xa1b2c3d4 / PCAPNG 0x0a0d0d0a)
    const magicAscii = magic.subarray(0, 4).toString("latin1");
    const m32be = magic.length >= 4 ? magic.readUInt32BE(0) : 0;
    if (
      ext === ".bin" ||
      ext === ".img" ||
      ext === ".fw" ||
      ext === ".pcap" ||
      ext === ".pcapng" ||
      magicAscii === "hsqs" ||
      magicAscii === "sqsh" ||
      m32be === 0x27051956 ||
      m32be === 0x0a0d0d0a ||
      m32be === 0xa1b2c3d4 ||
      m32be === 0xd4c3b2a1
    ) {
      frameworks.add(ext === ".pcap" || ext === ".pcapng" || m32be === 0x0a0d0d0a ? "Network Capture" : "Firmware Image");
      entryPoints.push({ path: abs, kind: "firmware_or_capture", evidence: "seen" });
      return {
        targetType: "firmware",
        targetHash,
        frameworks: Array.from(frameworks),
        detectedSdks: [],
        entryPoints,
        warnings
      };
    }

    // 9. JavaScript / HTML / Web bundle file
    if ([".js", ".mjs", ".cjs", ".html", ".htm", ".jsx", ".ts", ".tsx", ".map"].includes(ext)) {
      const sample = fs.readFileSync(abs, "utf8").slice(0, 262144);
      if (/__NEXT_DATA__|_next\/static/i.test(sample)) frameworks.add("Next.js");
      if (/webpackChunk|__webpack_require__/i.test(sample)) frameworks.add("Webpack");
      if (/import\.meta\.env|__vite_preload/i.test(sample)) frameworks.add("Vite");
      if (/React\.createElement|react-dom/i.test(sample)) frameworks.add("React");
      if (frameworks.size === 0) frameworks.add("JavaScript Bundle");
      for (const sdk of detectSdksInText(sample)) detectedSdks.add(sdk);
      entryPoints.push({ path: abs, kind: "js_bundle", evidence: "seen" });
      return {
        targetType: "web",
        targetHash,
        frameworks: Array.from(frameworks),
        detectedSdks: Array.from(detectedSdks),
        entryPoints,
        warnings
      };
    }

    return {
      targetType: "unknown",
      targetHash,
      frameworks: [],
      detectedSdks: [],
      entryPoints: [{ path: abs, kind: "file", evidence: "seen" }],
      warnings: ["Unrecognized file signature; static string & metadata triage will still run."]
    };
  }

  // === DIRECTORY FINGERPRINTING ===
  const { files, combinedText } = sampleDirectoryTexts(abs);
  const relFiles = files.map((f) => path.relative(abs, f).replace(/\\/g, "/"));
  const lowerFiles = new Set(relFiles.map((f) => f.toLowerCase()));

  for (const sdk of detectSdksInText(combinedText)) {
    detectedSdks.add(sdk);
  }

  // Check Electron app directory (resources/app.asar, app.asar, or package.json with electron)
  const asarFile = files.find((f) => f.toLowerCase().endsWith(".asar"));
  const pkgJsonPath = path.join(abs, "package.json");
  let pkgJson: Record<string, unknown> | undefined;
  if (fs.existsSync(pkgJsonPath)) {
    try {
      pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")) as Record<string, unknown>;
    } catch {
      // ignore invalid package.json
    }
  }
  const hasElectronDep = Boolean(
    pkgJson &&
      ((pkgJson.dependencies as Record<string, unknown> | undefined)?.electron ||
        (pkgJson.devDependencies as Record<string, unknown> | undefined)?.electron)
  );
  if (asarFile || hasElectronDep || /ipcMain|contextBridge\.exposeInMainWorld/.test(combinedText)) {
    frameworks.add("Electron");
    if (asarFile) {
      entryPoints.push({ path: path.relative(abs, asarFile).replace(/\\/g, "/"), kind: "electron_asar", evidence: "seen" });
    }
    if (typeof pkgJson?.main === "string") {
      entryPoints.push({ path: pkgJson.main, kind: "electron_main", evidence: "seen" });
    }
    return {
      targetType: "electron",
      targetHash,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(detectedSdks),
      entryPoints,
      warnings
    };
  }

  // Check Chrome Extension (manifest.json with manifest_version)
  const manifestPath = path.join(abs, "manifest.json");
  if (fs.existsSync(manifestPath)) {
    try {
      const mf = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
      if (typeof mf.manifest_version === "number") {
        frameworks.add(`Chrome Extension MV${mf.manifest_version}`);
        entryPoints.push({ path: "manifest.json", kind: "extension_manifest", evidence: "seen" });
        const bg = mf.background as Record<string, unknown> | undefined;
        if (typeof bg?.service_worker === "string") {
          entryPoints.push({ path: bg.service_worker, kind: "service_worker", evidence: "seen" });
        }
        return {
          targetType: "chrome_extension",
          targetHash,
          frameworks: Array.from(frameworks),
          detectedSdks: Array.from(detectedSdks),
          entryPoints,
          warnings
        };
      }
    } catch {
      // ignore
    }
  }

  // Check Tauri app
  if (
    relFiles.some((f) => f.endsWith("tauri.conf.json") || f.toLowerCase().includes("webview2loader.dll")) ||
    /__TAURI__|window\.__TAURI_INTERNALS__/.test(combinedText)
  ) {
    frameworks.add("Tauri");
    const conf = relFiles.find((f) => f.endsWith("tauri.conf.json"));
    if (conf) entryPoints.push({ path: conf, kind: "tauri_config", evidence: "seen" });
    return {
      targetType: "tauri",
      targetHash,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(detectedSdks),
      entryPoints,
      warnings
    };
  }

  // Check Unity IL2CPP directory
  if (
    relFiles.some((f) => f.toLowerCase().endsWith("global-metadata.dat") || f.toLowerCase().endsWith("gameassembly.dll"))
  ) {
    frameworks.add("Unity IL2CPP");
    const meta = relFiles.find((f) => f.toLowerCase().endsWith("global-metadata.dat"));
    if (meta) entryPoints.push({ path: meta, kind: "il2cpp_metadata", evidence: "seen" });
    return {
      targetType: "unity_il2cpp",
      targetHash,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(detectedSdks),
      entryPoints,
      warnings
    };
  }

  // Check Flutter directory
  if (relFiles.some((f) => f.toLowerCase().includes("libflutter") || f.toLowerCase().includes("flutter_assets"))) {
    frameworks.add("Flutter");
    entryPoints.push({ path: abs, kind: "flutter_bundle", evidence: "seen" });
    return {
      targetType: "flutter",
      targetHash,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(detectedSdks),
      entryPoints,
      warnings
    };
  }

  // Check .NET directory
  if (relFiles.some((f) => f.endsWith(".deps.json") || f.endsWith(".runtimeconfig.json"))) {
    frameworks.add(".NET");
    const dll = relFiles.find((f) => f.endsWith(".dll"));
    if (dll) entryPoints.push({ path: dll, kind: "dotnet_assembly", evidence: "seen" });
    return {
      targetType: "dotnet",
      targetHash,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(detectedSdks),
      entryPoints,
      warnings
    };
  }

  // Check Web / Next.js / Vite / Webpack directory
  if (
    relFiles.some((f) => f.endsWith(".js") || f.endsWith(".mjs") || f.endsWith(".html") || f.includes("_next/"))
  ) {
    if (relFiles.some((f) => f.includes("_next/") || f.includes(".next/")) || /__NEXT_DATA__/i.test(combinedText)) {
      frameworks.add("Next.js");
    }
    if (/webpackChunk|__webpack_require__/i.test(combinedText)) frameworks.add("Webpack");
    if (/import\.meta\.env|__vite_preload/i.test(combinedText) || lowerFiles.has("vite.config.js") || lowerFiles.has("vite.config.ts")) {
      frameworks.add("Vite");
    }
    if (/React\.createElement|react-dom/i.test(combinedText)) frameworks.add("React");
    if (frameworks.size === 0) frameworks.add("Web / JS App");

    const htmlEntry = relFiles.find((f) => f.endsWith("index.html"));
    if (htmlEntry) entryPoints.push({ path: htmlEntry, kind: "html_entry", evidence: "seen" });
    for (const jsFile of relFiles.filter((f) => /\.(m|c)?js$/.test(f)).slice(0, 5)) {
      entryPoints.push({ path: jsFile, kind: "js_bundle", evidence: "seen" });
    }
    return {
      targetType: "web",
      targetHash,
      frameworks: Array.from(frameworks),
      detectedSdks: Array.from(detectedSdks),
      entryPoints,
      warnings
    };
  }

  return {
    targetType: "unknown",
    targetHash,
    frameworks: Array.from(frameworks),
    detectedSdks: Array.from(detectedSdks),
    entryPoints: relFiles.slice(0, 5).map((f) => ({ path: f, kind: "file", evidence: "seen" })),
    warnings: ["Could not classify directory to a known app stack; generic inspection available."]
  };
}
