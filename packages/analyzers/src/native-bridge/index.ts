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

export interface NativeSectionInfo {
  name: string;
  virtualSize: number;
  rawSize: number;
  entropy: number;
}

export interface NativeHeaderSummary {
  format: "PE" | "ELF" | "Mach-O" | "WASM" | "Unknown";
  architecture: string;
  bits: 32 | 64 | 0;
  entryPointHex?: string;
  sections: NativeSectionInfo[];
  imports: string[];
  exports: string[];
  strings: string[];
}

export function computeShannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    freq[buf[i]!] = (freq[buf[i]!] ?? 0) + 1;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const count = freq[i]!;
    if (count === 0) continue;
    const p = count / buf.length;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

function extractPrintableStrings(buf: Buffer, minLen = 6, maxCount = 150): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const scanLimit = Math.min(buf.length, 2 * 1024 * 1024);
  let start = -1;

  for (let i = 0; i <= scanLimit; i++) {
    const b = i < scanLimit ? buf[i]! : 0;
    if (b >= 0x20 && b <= 0x7e) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      if (i - start >= minLen) {
        const s = buf.subarray(start, i).toString("ascii").trim();
        if (s.length >= minLen && !seen.has(s)) {
          seen.add(s);
          out.push(s);
          if (out.length >= maxCount) break;
        }
      }
      start = -1;
    }
  }
  return out;
}

function parsePE(buf: Buffer): NativeHeaderSummary {
  const sections: NativeSectionInfo[] = [];
  const imports: string[] = [];
  const exports: string[] = [];
  let architecture = "unknown";
  let bits: 32 | 64 | 0 = 0;
  let entryPointHex: string | undefined;

  if (buf.length >= 64) {
    const peOff = buf.readUInt32LE(0x3c);
    if (peOff + 24 <= buf.length && buf.subarray(peOff, peOff + 4).toString("ascii") === "PE\0\0") {
      const machine = buf.readUInt16LE(peOff + 4);
      const numSections = buf.readUInt16LE(peOff + 6);
      const optSize = buf.readUInt16LE(peOff + 20);
      const machineMap: Record<number, string> = {
        0x014c: "x86",
        0x8664: "x86_64",
        0xaa64: "arm64",
        0x01c4: "arm"
      };
      architecture = machineMap[machine] ?? `0x${machine.toString(16)}`;
      const optOff = peOff + 24;
      if (optOff + 20 <= buf.length) {
        const magic = buf.readUInt16LE(optOff);
        bits = magic === 0x20b ? 64 : magic === 0x10b ? 32 : 0;
        entryPointHex = `0x${buf.readUInt32LE(optOff + 16).toString(16)}`;
      }
      const secTableOff = optOff + optSize;
      for (let i = 0; i < Math.min(numSections, 32); i++) {
        const off = secTableOff + i * 40;
        if (off + 40 > buf.length) break;
        const name = buf.subarray(off, off + 8).toString("ascii").replace(/\0+$/, "");
        const virtualSize = buf.readUInt32LE(off + 8);
        const rawSize = buf.readUInt32LE(off + 16);
        const rawPtr = buf.readUInt32LE(off + 20);
        const slice = rawPtr + rawSize <= buf.length ? buf.subarray(rawPtr, rawPtr + Math.min(rawSize, 262144)) : Buffer.alloc(0);
        sections.push({ name: name || `.sec${i}`, virtualSize, rawSize, entropy: computeShannonEntropy(slice) });
      }
    }
  }

  const strings = extractPrintableStrings(buf);
  for (const s of strings) {
    if (/^[A-Za-z0-9_-]+\.dll$/i.test(s) && imports.length < 40) {
      imports.push(s);
    }
  }

  return { format: "PE", architecture, bits, entryPointHex, sections, imports, exports, strings };
}

function parseELF(buf: Buffer): NativeHeaderSummary {
  const sections: NativeSectionInfo[] = [];
  let bits: 32 | 64 | 0 = 0;
  let architecture = "unknown";
  let entryPointHex: string | undefined;

  if (buf.length >= 52) {
    const eiClass = buf[4];
    const eiData = buf[5]; // 1 = LE, 2 = BE
    bits = eiClass === 2 ? 64 : eiClass === 1 ? 32 : 0;
    const le = eiData !== 2;
    const eMachine = le ? buf.readUInt16LE(18) : buf.readUInt16BE(18);
    const machineMap: Record<number, string> = {
      3: "x86",
      40: "arm",
      62: "x86_64",
      183: "arm64",
      243: "riscv"
    };
    architecture = machineMap[eMachine] ?? `elf_machine_${eMachine}`;
    if (bits === 64 && buf.length >= 32) {
      const entry = le ? buf.readBigUInt64LE(24) : buf.readBigUInt64BE(24);
      entryPointHex = `0x${entry.toString(16)}`;
    } else if (bits === 32 && buf.length >= 28) {
      const entry = le ? buf.readUInt32LE(24) : buf.readUInt32BE(24);
      entryPointHex = `0x${entry.toString(16)}`;
    }
  }

  sections.push({
    name: "binary_image",
    virtualSize: buf.length,
    rawSize: buf.length,
    entropy: computeShannonEntropy(buf.subarray(0, Math.min(buf.length, 262144)))
  });

  const strings = extractPrintableStrings(buf);
  const imports = strings.filter((s) => /^lib[A-Za-z0-9_.-]+\.so(?:\.\d+)*$/.test(s)).slice(0, 40);

  return { format: "ELF", architecture, bits, entryPointHex, sections, imports, exports: [], strings };
}

function parseMachO(buf: Buffer): NativeHeaderSummary {
  const magic = buf.length >= 4 ? buf.readUInt32BE(0) : 0;
  const is64 = magic === 0xfeedfacf || magic === 0xcffaedfe;
  const isFat = magic === 0xcafebabe;
  const le = magic === 0xcefaedfe || magic === 0xcffaedfe;
  let architecture = isFat ? "universal" : "unknown";
  if (!isFat && buf.length >= 8) {
    const cpuType = le ? buf.readInt32LE(4) : buf.readInt32BE(4);
    if (cpuType === 0x01000007) architecture = "x86_64";
    else if (cpuType === 0x0100000c) architecture = "arm64";
    else if (cpuType === 7) architecture = "x86";
    else if (cpuType === 12) architecture = "arm";
  }

  const strings = extractPrintableStrings(buf);
  const imports = strings.filter((s) => s.endsWith(".dylib") || s.includes(".framework/")).slice(0, 40);

  return {
    format: "Mach-O",
    architecture,
    bits: is64 ? 64 : isFat ? 64 : 32,
    sections: [
      {
        name: "macho_image",
        virtualSize: buf.length,
        rawSize: buf.length,
        entropy: computeShannonEntropy(buf.subarray(0, Math.min(buf.length, 262144)))
      }
    ],
    imports,
    exports: [],
    strings
  };
}

function parseWasm(buf: Buffer): NativeHeaderSummary {
  const sections: NativeSectionInfo[] = [];
  const imports: string[] = [];
  const exports: string[] = [];

  const sectionNames: Record<number, string> = {
    0: "custom",
    1: "type",
    2: "import",
    3: "function",
    4: "table",
    5: "memory",
    6: "global",
    7: "export",
    8: "start",
    9: "element",
    10: "code",
    11: "data"
  };

  let pos = 8; // skip \0asm + version(4)
  const readVarUint = (): number => {
    let result = 0;
    let shift = 0;
    while (pos < buf.length && shift < 35) {
      const byte = buf[pos++]!;
      result |= (byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) break;
      shift += 7;
    }
    return result;
  };

  while (pos < buf.length && sections.length < 32) {
    const id = buf[pos++]!;
    const size = readVarUint();
    if (pos + size > buf.length) break;
    const payload = buf.subarray(pos, pos + size);
    sections.push({
      name: sectionNames[id] ?? `sec_${id}`,
      virtualSize: size,
      rawSize: size,
      entropy: computeShannonEntropy(payload)
    });

    // Decode export names (section id 7)
    if (id === 7 && payload.length > 0) {
      let p = 0;
      const readLocalVar = (): number => {
        let r = 0;
        let sh = 0;
        while (p < payload.length && sh < 35) {
          const b = payload[p++]!;
          r |= (b & 0x7f) << sh;
          if ((b & 0x80) === 0) break;
          sh += 7;
        }
        return r;
      };
      const count = readLocalVar();
      for (let i = 0; i < Math.min(count, 100) && p < payload.length; i++) {
        const nameLen = readLocalVar();
        if (p + nameLen > payload.length) break;
        const expName = payload.subarray(p, p + nameLen).toString("utf8");
        p += nameLen;
        if (p < payload.length) {
          p++; // kind
          readLocalVar(); // index
        }
        if (expName) exports.push(expName);
      }
    }

    pos += size;
  }

  return {
    format: "WASM",
    architecture: "wasm32",
    bits: 32,
    sections,
    imports,
    exports,
    strings: extractPrintableStrings(buf, 5, 100)
  };
}

export function inspectNativeBinaryFast(filePath: string): NativeHeaderSummary {
  const buf = fs.readFileSync(filePath);
  if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d) {
    return parseWasm(buf);
  }
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return parseELF(buf);
  }
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return parsePE(buf);
  }
  if (buf.length >= 4) {
    const m = buf.readUInt32BE(0);
    if (m === 0xfeedface || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xcffaedfe || m === 0xcafebabe) {
      return parseMachO(buf);
    }
  }
  return {
    format: "Unknown",
    architecture: "unknown",
    bits: 0,
    sections: [],
    imports: [],
    exports: [],
    strings: extractPrintableStrings(buf)
  };
}

export class NativeBinaryAnalyzer implements AnalyzerPlugin {
  public readonly id = "native-bridge";
  public readonly name = "Tiered Native Binary Analyzer (PE/ELF/Mach-O/WASM + Lazy Decompiler Bridges)";
  public readonly supportedTypes = ["native_pe", "native_elf", "native_macho", "wasm"] as const;

  public canHandle(_target: string, targetType: string): boolean {
    return (
      targetType === "native_pe" ||
      targetType === "native_elf" ||
      targetType === "native_macho" ||
      targetType === "wasm"
    );
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    const abs = path.resolve(ctx.target);
    const artifacts: ArtifactRecord[] = [];
    const warnings: string[] = [];
    const entryPoints: EntryPoint[] = [];

    // Tier 1: Sub-second pure-TypeScript binary header, section entropy, import/export, and string parser
    const parsed = inspectNativeBinaryFast(abs);
    const base = path.basename(abs);

    entryPoints.push({
      path: base,
      kind: `${parsed.format.toLowerCase()}_${parsed.architecture}`,
      evidence: "seen"
    });

    const highEntropySections = parsed.sections.filter((s) => s.entropy >= 7.2);
    artifacts.push({
      session_id: ctx.sessionId,
      kind: "manifest",
      name: `${parsed.format} (${parsed.architecture}${parsed.bits ? ` ${parsed.bits}-bit` : ""})`,
      location: base,
      summary: `${parsed.format} binary ${base}: arch=${parsed.architecture}, entry=${parsed.entryPointHex ?? "n/a"}, sections=${parsed.sections.length}, imports=${parsed.imports.length}, exports=${parsed.exports.length}${highEntropySections.length > 0 ? `, high_entropy_sections=${highEntropySections.map((s) => s.name).join(",")}` : ""}`,
      evidence: "seen",
      metadata: {
        format: parsed.format,
        architecture: parsed.architecture,
        bits: parsed.bits,
        entry_point: parsed.entryPointHex,
        sections: parsed.sections,
        packed_indicator: highEntropySections.length > 0
      }
    });

    for (const imp of parsed.imports) {
      artifacts.push({
        session_id: ctx.sessionId,
        kind: "symbols",
        name: `import:${imp}`,
        location: base,
        summary: `Imported library/symbol ${imp}`,
        evidence: "seen",
        metadata: { symbol_kind: "import" }
      });
    }

    for (const exp of parsed.exports) {
      artifacts.push({
        session_id: ctx.sessionId,
        kind: "symbols",
        name: `export:${exp}`,
        location: base,
        summary: `Exported function "${exp}"`,
        evidence: "seen",
        metadata: { symbol_kind: "export" }
      });
    }

    for (const rawStr of parsed.strings.slice(0, 80)) {
      const clean = redactString(rawStr).value;
      const isUrl = /^https?:\/\//i.test(clean);
      artifacts.push({
        session_id: ctx.sessionId,
        kind: isUrl ? "endpoints" : "strings",
        name: isUrl ? `GET ${clean}` : clean.slice(0, 120),
        location: base,
        summary: isUrl ? `Embedded URL in ${base}: ${clean}` : `Printable string in ${base}`,
        evidence: "seen",
        metadata: isUrl ? { protocol: "rest", method: "GET", path: clean } : undefined
      });
    }

    // Tier 2 (Optional lazy external bridges): rizin / llvm-objdump / Ghidra / IDA / Hopper / Binary Ninja
    const rizinBin = resolveBinaryOnPath(["rizin", "r2"]);
    if (rizinBin && !ctx.cleanRoom) {
      const rzOut = await safeExecFile(rizinBin, ["-q", "-c", "iij", abs], {
        timeoutMs: Math.min(ctx.timeoutMs, 15000)
      });
      if (rzOut.exitCode === 0 && rzOut.stdout.trim().startsWith("[")) {
        try {
          const rzImports = JSON.parse(rzOut.stdout) as Array<{ name?: string; libname?: string }>;
          for (const imp of rzImports.slice(0, 60)) {
            if (!imp.name) continue;
            artifacts.push({
              session_id: ctx.sessionId,
              kind: "symbols",
              name: imp.name,
              location: `${base} (rizin)`,
              summary: `Rizin import ${imp.name}${imp.libname ? ` from ${imp.libname}` : ""}`,
              evidence: "seen"
            });
          }
        } catch {
          // ignore non-JSON rizin output
        }
      } else if (rzOut.timedOut) {
        warnings.push("rizin static import pass timed out; kept fast built-in binary triage.");
      }
    }

    const availableBridges: string[] = [];
    if (rizinBin) availableBridges.push("rizin");
    if (resolveBinaryOnPath(["llvm-objdump", "objdump"])) availableBridges.push("llvm-objdump");
    if (
      resolveBinaryOnPath(["analyzeHeadless", "analyzeHeadless.bat"]) ||
      process.env.GHIDRA_HOME
    ) {
      availableBridges.push("ghidra");
    }
    if (resolveBinaryOnPath(["idat64", "ida64", "ida"])) availableBridges.push("ida");
    if (resolveBinaryOnPath(["hopper"])) availableBridges.push("hopper");
    if (resolveBinaryOnPath(["binaryninja"])) availableBridges.push("binaryninja");

    if (availableBridges.length === 0) {
      warnings.push(
        "No external native decompilers (rizin, llvm-objdump, Ghidra, IDA, Hopper, Binary Ninja) detected on PATH; completed fast built-in header/section/entropy/string triage. Run `zrea doctor` for install commands."
      );
    }

    return {
      artifacts,
      frameworks: [`${parsed.format} (${parsed.architecture})`],
      entryPoints,
      recommendedQueries: ["manifest", "symbols", "strings", "endpoints"],
      warnings
    };
  }
}
