import fs from "node:fs";
import {
  detectInstalledEngines,
  getInstallHintForCurrentOS,
  getZreaConfigPath,
  isDaemonRunning,
  SessionStore,
  type EngineStatus
} from "@sonnevhq/zrea-core";
import { measureToolSchemaBytes, ZREA_MCP_TOOLS } from "@sonnevhq/zrea-mcp";
import { resolveDefaultSkillPath } from "./setup.js";

export interface DoctorReport {
  node_version: string;
  platform: NodeJS.Platform;
  arch: string;
  sqlite_backend: "node:sqlite" | "json-fallback";
  mcp_tool_count: number;
  mcp_schema_bytes: number;
  mcp_schema_within_budget: boolean;
  skill_bytes: number;
  skill_within_budget: boolean;
  daemon_running: boolean;
  daemon_port?: number;
  config_path: string;
  engines: Array<EngineStatus & { os_install_hint: string }>;
}

export async function runDoctor(): Promise<DoctorReport> {
  const store = new SessionStore(":memory:");
  const backend = store.backend;
  store.close();

  const schemaBytes = measureToolSchemaBytes();
  const skillPath = resolveDefaultSkillPath();
  const skillBytes = fs.existsSync(skillPath) ? fs.statSync(skillPath).size : 0;
  const daemonState = await isDaemonRunning();
  const engines = detectInstalledEngines().map((eng) => ({
    ...eng,
    os_install_hint: getInstallHintForCurrentOS(eng)
  }));

  return {
    node_version: process.version,
    platform: process.platform,
    arch: process.arch,
    sqlite_backend: backend,
    mcp_tool_count: ZREA_MCP_TOOLS.length,
    mcp_schema_bytes: schemaBytes,
    mcp_schema_within_budget: schemaBytes <= 3072,
    skill_bytes: skillBytes,
    skill_within_budget: skillBytes > 0 && skillBytes <= 6144,
    daemon_running: Boolean(daemonState),
    daemon_port: daemonState?.port,
    config_path: getZreaConfigPath(),
    engines
  };
}

export function formatDoctorReport(report: DoctorReport): string {
  const lines: string[] = [
    "ZREA Doctor â€” Environment & Engine Diagnostics",
    "==============================================",
    `Node.js       : ${report.node_version} (${report.platform}/${report.arch})`,
    `SQLite Store  : ${report.sqlite_backend}`,
    `MCP Footprint : ${report.mcp_tool_count} tools, ${report.mcp_schema_bytes} bytes (${report.mcp_schema_within_budget ? "OK <= 3 KB" : "OVER BUDGET"})`,
    `SKILL.md Size : ${report.skill_bytes} bytes (${report.skill_within_budget ? "OK <= 6 KB" : "MISSING/OVER"})`,
    `Local Daemon  : ${report.daemon_running ? `running on 127.0.0.1:${report.daemon_port}` : "stopped (auto-fallback to embedded SQLite)"}`,
    `Scope Config  : ${report.config_path}`,
    "",
    "Engines & Optional External Bridges:"
  ];

  for (const eng of report.engines) {
    const badge = eng.installed ? "[OK]     " : "[MISSING]";
    lines.push(`  ${badge} ${eng.name.padEnd(16)} (${eng.category}) ${eng.installed ? eng.path ?? "" : `-> ${eng.os_install_hint}`}`);
  }

  lines.push("");
  lines.push("Note: Missing optional engines never block ZREA. Built-in static engines run immediately and degrade gracefully.");
  return lines.join("\n");
}
