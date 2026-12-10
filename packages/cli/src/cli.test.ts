import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveDefaultSkillPath, runDoctor, runSetup } from "./index.js";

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

describe("zrea CLI setup, doctor & SKILL.md budgets", () => {
  it("keeps skill/SKILL.md strictly <= 6 KB", () => {
    const skillPath = resolveDefaultSkillPath();
    expect(fs.existsSync(skillPath)).toBe(true);
    const size = fs.statSync(skillPath).size;
    expect(size).toBeGreaterThan(500);
    expect(size).toBeLessThanOrEqual(6144);
  });

  it("supports setup --dry-run and creates .bak backups when writing real configs", () => {
    const fakeHome = makeTempDir("zrea-home-");
    const existingClaude = path.join(fakeHome, ".claude.json");
    fs.writeFileSync(existingClaude, JSON.stringify({ existing: true }), "utf8");

    // Dry run must NOT modify files
    const dryActions = runSetup({ homeDir: fakeHome, dryRun: true, clients: ["claude", "codex", "cursor", "gemini"] });
    expect(dryActions.every((a) => a.status === "planned")).toBe(true);
    expect(JSON.parse(fs.readFileSync(existingClaude, "utf8")).mcpServers).toBeUndefined();

    // Real run writes all 4 clients and backs up existing .claude.json
    const realActions = runSetup({ homeDir: fakeHome, dryRun: false, clients: ["claude", "codex", "cursor", "gemini"] });
    expect(realActions.filter((a) => a.status === "written")).toHaveLength(8);

    const claudeAction = realActions.find((a) => a.client === "claude" && a.kind === "mcp_config");
    expect(claudeAction?.backupPath).toBeDefined();
    expect(fs.existsSync(claudeAction!.backupPath!)).toBe(true);

    const updatedClaude = JSON.parse(fs.readFileSync(existingClaude, "utf8")) as {
      existing: boolean;
      mcpServers: { zrea: { command: string } };
    };
    expect(updatedClaude.existing).toBe(true);
    expect(updatedClaude.mcpServers.zrea.command).toBe("npx");

    const codexToml = fs.readFileSync(path.join(fakeHome, ".codex", "config.toml"), "utf8");
    expect(codexToml).toContain("[mcp_servers.zrea]");

    expect(fs.existsSync(path.join(fakeHome, ".cursor", "skills", "zrea", "SKILL.md"))).toBe(true);
    expect(fs.existsSync(path.join(fakeHome, ".gemini", "skills", "zrea", "SKILL.md"))).toBe(true);
  });

  it("reports accurate doctor diagnostics with schema & skill within budget", async () => {
    const report = await runDoctor();
    expect(report.mcp_tool_count).toBe(5);
    expect(report.mcp_schema_within_budget).toBe(true);
    expect(report.skill_within_budget).toBe(true);
    expect(report.engines.some((e) => e.name === "zrea-static-core" && e.installed)).toBe(true);
  });
});
