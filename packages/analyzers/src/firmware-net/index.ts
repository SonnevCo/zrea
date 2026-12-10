import fs from "node:fs";
import path from "node:path";
import {
  redactString,
  resolveBinaryOnPath,
  type AnalysisContext,
  type AnalyzerPlugin,
  type AnalyzerResult,
  type ArtifactRecord,
  type EntryPoint
} from "@sonnevhq/zrea-core";

interface FirmwareSig {
  name: string;
  magic: Buffer;
}

const FIRMWARE_SIGNATURES: FirmwareSig[] = [
  { name: "SquashFS (LE)", magic: Buffer.from("hsqs", "ascii") },
  { name: "SquashFS (BE)", magic: Buffer.from("sqsh", "ascii") },
  { name: "Gzip Archive", magic: Buffer.from([0x1f, 0x8b, 0x08]) },
  { name: "U-Boot uImage", magic: Buffer.from([0x27, 0x05, 0x19, 0x56]) },
  { name: "ELF Executable", magic: Buffer.from([0x7f, 0x45, 0x4c, 0x46]) },
  { name: "CPIO Newc", magic: Buffer.from("070701", "ascii") },
  { name: "ZIP Archive", magic: Buffer.from([0x50, 0x4b, 0x03, 0x04]) }
];

export class FirmwareNetAnalyzer implements AnalyzerPlugin {
  public readonly id = "firmware-net";
  public readonly name = "Firmware & Network Capture Analyzer";
  public readonly supportedTypes = ["firmware"] as const;

  public canHandle(_target: string, targetType: string): boolean {
    return targetType === "firmware";
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    const abs = path.resolve(ctx.target);
    const base = path.basename(abs);
    const buf = fs.readFileSync(abs);
    const artifacts: ArtifactRecord[] = [];
    const warnings: string[] = [];
    const entryPoints: EntryPoint[] = [{ path: base, kind: "firmware_blob", evidence: "seen" }];

    const ext = path.extname(abs).toLowerCase();
    const isPcap =
      ext === ".pcap" ||
      ext === ".pcapng" ||
      (buf.length >= 4 &&
        (buf.readUInt32BE(0) === 0x0a0d0d0a ||
          buf.readUInt32BE(0) === 0xa1b2c3d4 ||
          buf.readUInt32BE(0) === 0xd4c3b2a1));

    if (isPcap) {
      artifacts.push({
        session_id: ctx.sessionId,
        kind: "manifest",
        name: `PCAP Capture ${base}`,
        location: base,
        summary: `Network capture file ${base} (${buf.length} bytes)`,
        evidence: "seen",
        metadata: { capture_format: ext === ".pcapng" || buf.readUInt32BE(0) === 0x0a0d0d0a ? "pcapng" : "pcap", size_bytes: buf.length }
      });

      const text = buf.subarray(0, Math.min(buf.length, 1024 * 1024)).toString("latin1");
      const httpReqs = Array.from(
        new Set(text.match(/\b(?:GET|POST|PUT|PATCH|DELETE)\s+\/[A-Za-z0-9_./?=&%-]{1,120}\s+HTTP\/1\.[01]/g) ?? [])
      ).slice(0, 40);
      for (const reqLine of httpReqs) {
        const clean = redactString(reqLine).value;
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "endpoints",
          name: clean.replace(/\s+HTTP\/1\.[01]$/, ""),
          location: base,
          summary: `HTTP request observed in capture: ${clean}`,
          evidence: "seen"
        });
      }

      if (!resolveBinaryOnPath(["tshark"])) {
        warnings.push("Optional `tshark` not installed; ran fast built-in PCAP header/HTTP scanner. Run `zrea doctor` for install hints.");
      }
    } else {
      const scanBuf = buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024));
      const foundSigs: Array<{ name: string; offset: number }> = [];
      for (const sig of FIRMWARE_SIGNATURES) {
        let pos = 0;
        let hits = 0;
        while (pos < scanBuf.length && hits < 5) {
          const idx = scanBuf.indexOf(sig.magic, pos);
          if (idx === -1) break;
          foundSigs.push({ name: sig.name, offset: idx });
          pos = idx + sig.magic.length;
          hits++;
        }
      }

      artifacts.push({
        session_id: ctx.sessionId,
        kind: "manifest",
        name: `Firmware Image ${base}`,
        location: base,
        summary: `Firmware binary ${base} (${buf.length} bytes, ${foundSigs.length} embedded signature(s) found)`,
        evidence: "seen",
        metadata: { size_bytes: buf.length, signatures: foundSigs }
      });

      for (const hit of foundSigs) {
        artifacts.push({
          session_id: ctx.sessionId,
          kind: "symbols",
          name: `${hit.name}@0x${hit.offset.toString(16)}`,
          location: base,
          summary: `Embedded ${hit.name} header at offset 0x${hit.offset.toString(16)}`,
          evidence: "seen",
          metadata: { signature: hit.name, offset: hit.offset }
        });
      }

      if (!resolveBinaryOnPath(["binwalk"])) {
        warnings.push("Optional `binwalk` not installed; ran built-in firmware signature scanner. Run `zrea doctor` for install hints.");
      }
    }

    return {
      artifacts,
      frameworks: [isPcap ? "Network Capture" : "Firmware Image"],
      entryPoints,
      recommendedQueries: ["manifest", "symbols", "endpoints", "strings"],
      warnings
    };
  }
}
