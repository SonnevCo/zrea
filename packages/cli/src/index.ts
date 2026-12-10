#!/usr/bin/env node
import {
  callDaemonRpc,
  isDaemonRunning,
  LocalDaemonServer,
  type DiffFocus,
  type QueryKind,
  type TraceMode,
  type VerifyMode
} from "@sonnevhq/zrea-core";
import { ZreaEngine } from "@sonnevhq/zrea-analyzers";
import { dispatchZreaTool, startLocalHttpMcpServer, startStdioMcpServer } from "@sonnevhq/zrea-mcp";
import { formatDoctorReport, runDoctor } from "./doctor.js";
import { runSetup, type SupportedClient } from "./setup.js";

interface ParsedFlags {
  positional: string[];
  flags: Record<string, string | boolean>;
}

export function parseCliArgs(argv: string[]): ParsedFlags {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token.startsWith("--")) {
      const eqIdx = token.indexOf("=");
      if (eqIdx > 2) {
        flags[token.slice(2, eqIdx)] = token.slice(eqIdx + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === "-h") {
      flags.help = true;
    } else if (token === "-v") {
      flags.version = true;
    } else {
      positional.push(token);
    }
  }

  return { positional, flags };
}

function printHelp(): void {
  console.log(`ZREA v0.1.0 â€” Zero-Bloat Reverse Engineer Anything

Usage:
  zrea <command> [arguments] [options]

Commands:
  setup [--dry-run] [--clients claude,codex,cursor,gemini]
      Register ZREA 5-tool MCP + SKILL.md for installed AI coding agents (creates .bak backups).
  doctor [--json]
      Check Node, SQLite, schema/skill sizes, and optional external RE engines with OS install hints.
  daemon <start|stop|status> [--port 47921]
      Manage the shared 127.0.0.1 local SQLite cache daemon.
  mcp [--http] [--port 47922]
      Start the 5-tool MCP server (stdio by default, or localhost HTTP with --http).

  probe <target> [--goal <text>] [--clean-room] [--json]
      Fingerprint target, detect frameworks/SDKs/entry points, cache index, return session_id.
  query <session_id> <kind> <selector> [--cursor <c>] [--max-tokens 1500] [--clean-room] [--json]
      Token-budgeted query over indexed artifacts (endpoints, ipc, configs, manifest, symbols, strings, sdk_usage, ast, decompile, call_graph).
  trace <session_id> <mode> [--url <target>] [--filter <re>] [--duration 5] [--no-redact] [--json]
      Runtime capture (web_cdp, electron_ipc, http_proxy, frida) with mandatory local redaction.
  diff <target_a> <target_b> [--focus endpoints,feature_flags,...] [--max-tokens 1500] [--json]
      Cross-version behavioral changelog across two targets or sessions.
  verify <session_id> <mode> [--rebuild-cmd <url_or_cmd>] [--output-dir <dir>] [--json]
      Export clean-room spec (generate_spec), stateful mock server (generate_mock), or run parity tests (diff_test).
`);
}

export async function runCli(argv: string[]): Promise<number> {
  const { positional, flags } = parseCliArgs(argv);
  const cmd = positional[0];

  if (flags.version) {
    console.log("0.1.0");
    return 0;
  }

  if (!cmd || flags.help) {
    printHelp();
    return 0;
  }

  const asJson = Boolean(flags.json);

  switch (cmd) {
    case "doctor": {
      const report = await runDoctor();
      if (asJson) console.log(JSON.stringify(report, null, 2));
      else console.log(formatDoctorReport(report));
      return 0;
    }

    case "setup": {
      const clientsRaw = typeof flags.clients === "string" ? flags.clients : undefined;
      const clients = clientsRaw
        ? (clientsRaw.split(",").map((s) => s.trim()).filter(Boolean) as SupportedClient[])
        : undefined;
      const actions = runSetup({
        dryRun: Boolean(flags["dry-run"]),
        clients
      });
      if (asJson) {
        console.log(JSON.stringify({ dry_run: Boolean(flags["dry-run"]), actions }, null, 2));
      } else {
        console.log(flags["dry-run"] ? "ZREA Setup (DRY RUN â€” no files modified):" : "ZREA Setup Complete:");
        for (const a of actions) {
          console.log(`  [${a.status.toUpperCase()}] ${a.client} (${a.kind}): ${a.targetPath}${a.backupPath ? ` (backup: ${a.backupPath})` : ""}`);
        }
      }
      return 0;
    }

    case "daemon": {
      const sub = positional[1] ?? "status";
      if (sub === "status") {
        const state = await isDaemonRunning();
        console.log(JSON.stringify(state ? { running: true, ...state } : { running: false }, null, 2));
        return 0;
      }
      if (sub === "stop") {
        const state = await isDaemonRunning();
        if (!state) {
          console.log("ZREA daemon is not running.");
          return 0;
        }
        await callDaemonRpc("shutdown", {});
        console.log(`Stopped ZREA daemon (pid ${state.pid}) on 127.0.0.1:${state.port}.`);
        return 0;
      }
      if (sub === "start") {
        const port = typeof flags.port === "string" ? Number(flags.port) : undefined;
        const engine = new ZreaEngine();
        const daemon = new LocalDaemonServer(async (method, params) =>
          dispatchZreaTool(method, params, { engine, useDaemonIfAvailable: false })
        );
        const state = await daemon.start(port);
        console.log(`ZREA daemon listening on http://${state.host}:${state.port} (pid ${state.pid})`);
        const shutdown = async () => {
          await daemon.stop();
          engine.close();
          process.exit(0);
        };
        process.once("SIGINT", () => void shutdown());
        process.once("SIGTERM", () => void shutdown());
        await new Promise(() => {});
      }
      throw new Error(`Unknown daemon subcommand "${sub}". Use start, stop, or status.`);
    }

    case "mcp": {
      if (flags.http) {
        const port = typeof flags.port === "string" ? Number(flags.port) : 47922;
        const srv = await startLocalHttpMcpServer(port);
        console.error(`ZREA MCP HTTP server listening on http://127.0.0.1:${srv.port}/mcp`);
        process.once("SIGINT", () => void srv.close().then(() => process.exit(0)));
        process.once("SIGTERM", () => void srv.close().then(() => process.exit(0)));
        await new Promise(() => {});
      } else {
        await startStdioMcpServer();
      }
      return 0;
    }

    case "probe": {
      const target = positional[1];
      if (!target) throw new Error("Usage: zrea probe <target> [--goal ...] [--clean-room] [--json]");
      const result = await dispatchZreaTool(
        "probe",
        {
          target,
          goal: typeof flags.goal === "string" ? flags.goal : undefined,
          clean_room: Boolean(flags["clean-room"])
        },
        { useDaemonIfAvailable: !flags["no-daemon"] }
      );
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    case "query": {
      const sessionId = positional[1];
      const kind = positional[2] as QueryKind | undefined;
      const selector = positional[3] ?? "*";
      if (!sessionId || !kind) {
        throw new Error("Usage: zrea query <session_id> <kind> <selector> [--cursor ...] [--max-tokens 1500] [--clean-room]");
      }
      const result = await dispatchZreaTool(
        "query",
        {
          session_id: sessionId,
          kind,
          selector,
          cursor: typeof flags.cursor === "string" ? flags.cursor : undefined,
          max_tokens: typeof flags["max-tokens"] === "string" ? Number(flags["max-tokens"]) : undefined,
          clean_room: Boolean(flags["clean-room"])
        },
        { useDaemonIfAvailable: !flags["no-daemon"] }
      );
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    case "trace": {
      const sessionId = positional[1];
      const mode = (positional[2] ?? "web_cdp") as TraceMode;
      if (!sessionId) {
        throw new Error("Usage: zrea trace <session_id> <mode> [--url ...] [--filter ...] [--duration 5] [--no-redact]");
      }
      const result = await dispatchZreaTool(
        "trace",
        {
          session_id: sessionId,
          mode,
          url_or_launch: typeof flags.url === "string" ? flags.url : undefined,
          filter: typeof flags.filter === "string" ? flags.filter : undefined,
          duration_sec: typeof flags.duration === "string" ? Number(flags.duration) : undefined,
          redact: flags["no-redact"] ? false : true
        },
        { useDaemonIfAvailable: !flags["no-daemon"] }
      );
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    case "diff": {
      const targetA = positional[1];
      const targetB = positional[2];
      if (!targetA || !targetB) {
        throw new Error("Usage: zrea diff <target_a> <target_b> [--focus endpoints,feature_flags,...] [--max-tokens 1500]");
      }
      const focus =
        typeof flags.focus === "string"
          ? (flags.focus.split(",").map((s) => s.trim()).filter(Boolean) as DiffFocus[])
          : undefined;
      const result = await dispatchZreaTool(
        "diff",
        {
          target_a: targetA,
          target_b: targetB,
          focus,
          max_tokens: typeof flags["max-tokens"] === "string" ? Number(flags["max-tokens"]) : undefined
        },
        { useDaemonIfAvailable: !flags["no-daemon"] }
      );
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    case "verify": {
      const sessionId = positional[1];
      const mode = (positional[2] ?? "generate_spec") as VerifyMode;
      if (!sessionId) {
        throw new Error("Usage: zrea verify <session_id> <generate_spec|generate_mock|diff_test> [--rebuild-cmd ...] [--output-dir ...]");
      }
      const result = await dispatchZreaTool(
        "verify",
        {
          session_id: sessionId,
          mode,
          rebuild_cmd: typeof flags["rebuild-cmd"] === "string" ? flags["rebuild-cmd"] : undefined,
          output_dir: typeof flags["output-dir"] === "string" ? flags["output-dir"] : undefined
        },
        { useDaemonIfAvailable: !flags["no-daemon"] }
      );
      console.log(JSON.stringify(result, null, 2));
      return 0;
    }

    default:
      throw new Error(`Unknown command "${cmd}". Run "zrea --help" for usage.`);
  }
}

export * from "./setup.js";
export * from "./doctor.js";

// Execute when run directly as CLI bin
const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith("index.js") ||
    process.argv[1].endsWith("index.ts") ||
    process.argv[1].endsWith("zrea"));

if (isDirectRun) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exitCode = 1;
    });
}
