import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type SupportedClient = "claude" | "codex" | "cursor" | "gemini";

export interface SetupAction {
  client: SupportedClient;
  kind: "mcp_config" | "skill";
  targetPath: string;
  backupPath?: string;
  status: "planned" | "written" | "skipped";
  note: string;
}

export interface SetupOptions {
  homeDir?: string;
  clients?: SupportedClient[];
  dryRun?: boolean;
  skillSourcePath?: string;
  zreaCommand?: string;
  zreaArgs?: string[];
}

export function resolveDefaultSkillPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, "../skill/SKILL.md"),
    path.resolve(here, "../../../skill/SKILL.md"),
    path.resolve(here, "../../../../skill/SKILL.md"),
    path.resolve(process.cwd(), "skill/SKILL.md")
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return candidates[0]!;
}

function backupFileIfExists(filePath: string, dryRun: boolean): string | undefined {
  if (!fs.existsSync(filePath)) return undefined;
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const backupPath = `${filePath}.${stamp}.bak`;
  if (!dryRun) {
    fs.copyFileSync(filePath, backupPath);
  }
  return backupPath;
}

function upsertJsonMcpConfig(
  filePath: string,
  zreaCommand: string,
  zreaArgs: string[],
  dryRun: boolean
): { backupPath?: string } {
  let current: Record<string, unknown> = {};
  if (fs.existsSync(filePath)) {
    try {
      current = JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<string, unknown>;
    } catch {
      current = {};
    }
  }
  const backupPath = backupFileIfExists(filePath, dryRun);
  const existingServers = (current.mcpServers as Record<string, unknown> | undefined) ?? {};
  const updated = {
    ...current,
    mcpServers: {
      ...existingServers,
      zrea: {
        command: zreaCommand,
        args: zreaArgs
      }
    }
  };
  if (!dryRun) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, JSON.stringify(updated, null, 2) + "\n", "utf8");
  }
  return { backupPath };
}

function upsertCodexTomlConfig(
  filePath: string,
  zreaCommand: string,
  zreaArgs: string[],
  dryRun: boolean
): { backupPath?: string } {
  const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : "";
  const backupPath = backupFileIfExists(filePath, dryRun);

  const block = [
    "[mcp_servers.zrea]",
    `command = ${JSON.stringify(zreaCommand)}`,
    `args = [${zreaArgs.map((a) => JSON.stringify(a)).join(", ")}]`,
    ""
  ].join("\n");

  const sectionRe = /\[mcp_servers\.zrea\][\s\S]*?(?=\n\[|$)/;
  const updated = sectionRe.test(existing)
    ? existing.replace(sectionRe, block.trimEnd())
    : `${existing.trimEnd()}${existing.trim().length > 0 ? "\n\n" : ""}${block}`;

  if (!dryRun) {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, updated, "utf8");
  }
  return { backupPath };
}

export function runSetup(options: SetupOptions = {}): SetupAction[] {
  const home = options.homeDir ?? os.homedir();
  const dryRun = Boolean(options.dryRun);
  const clients: SupportedClient[] =
    options.clients && options.clients.length > 0
      ? options.clients
      : ["claude", "codex", "cursor", "gemini"];

  const zreaCommand = options.zreaCommand ?? "npx";
  const zreaArgs = options.zreaArgs ?? ["-y", "@sonnevhq/zrea", "mcp"];
  const skillSrc = options.skillSourcePath ?? resolveDefaultSkillPath();
  const skillExists = fs.existsSync(skillSrc);
  const actions: SetupAction[] = [];

  const clientSpecs: Record<
    SupportedClient,
    { mcpPath: string; mcpFormat: "json" | "toml"; skillPath: string }
  > = {
    claude: {
      mcpPath: path.join(home, ".claude.json"),
      mcpFormat: "json",
      skillPath: path.join(home, ".claude", "skills", "zrea", "SKILL.md")
    },
    codex: {
      mcpPath: path.join(home, ".codex", "config.toml"),
      mcpFormat: "toml",
      skillPath: path.join(home, ".codex", "skills", "zrea", "SKILL.md")
    },
    cursor: {
      mcpPath: path.join(home, ".cursor", "mcp.json"),
      mcpFormat: "json",
      skillPath: path.join(home, ".cursor", "skills", "zrea", "SKILL.md")
    },
    gemini: {
      mcpPath: path.join(home, ".gemini", "settings.json"),
      mcpFormat: "json",
      skillPath: path.join(home, ".gemini", "skills", "zrea", "SKILL.md")
    }
  };

  for (const client of clients) {
    const spec = clientSpecs[client];
    const mcpResult =
      spec.mcpFormat === "toml"
        ? upsertCodexTomlConfig(spec.mcpPath, zreaCommand, zreaArgs, dryRun)
        : upsertJsonMcpConfig(spec.mcpPath, zreaCommand, zreaArgs, dryRun);

    actions.push({
      client,
      kind: "mcp_config",
      targetPath: spec.mcpPath,
      backupPath: mcpResult.backupPath,
      status: dryRun ? "planned" : "written",
      note: dryRun ? "Would register ZREA 5-tool MCP server" : "Registered ZREA 5-tool MCP server"
    });

    if (!skillExists) {
      actions.push({
        client,
        kind: "skill",
        targetPath: spec.skillPath,
        status: "skipped",
        note: `Source SKILL.md not found at ${skillSrc}`
      });
      continue;
    }

    const skillBackup = backupFileIfExists(spec.skillPath, dryRun);
    if (!dryRun) {
      fs.mkdirSync(path.dirname(spec.skillPath), { recursive: true });
      fs.copyFileSync(skillSrc, spec.skillPath);
    }
    actions.push({
      client,
      kind: "skill",
      targetPath: spec.skillPath,
      backupPath: skillBackup,
      status: dryRun ? "planned" : "written",
      note: dryRun ? `Would install SKILL.md from ${skillSrc}` : "Installed universal ZREA SKILL.md"
    });
  }

  return actions;
}
