import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import type {
  ArtifactRecord,
  QueryKind,
  SessionRecord,
  TraceEventRecord
} from "./types.js";
import { getZreaHomeDir } from "./scope.js";

const require = createRequire(import.meta.url);

interface SqliteStatement {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Record<string, unknown>[];
}

interface SqliteDbLike {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

interface JsonFallbackState {
  sessions: Record<string, SessionRecord>;
  artifacts: Array<ArtifactRecord & { id: string }>;
  traces: TraceEventRecord[];
}

function tryOpenNodeSqlite(dbPath: string): SqliteDbLike | null {
  try {
    const mod = require("node:sqlite") as { DatabaseSync: new (filename: string) => SqliteDbLike };
    if (typeof mod?.DatabaseSync === "function") {
      return new mod.DatabaseSync(dbPath);
    }
    return null;
  } catch {
    return null;
  }
}

export class SessionStore {
  private readonly dbPath: string;
  private readonly jsonFallbackPath: string;
  private db: SqliteDbLike | null = null;
  private fallbackState: JsonFallbackState | null = null;
  public readonly backend: "node:sqlite" | "json-fallback";

  constructor(dbPath?: string) {
    const defaultDir = getZreaHomeDir();
    this.dbPath = dbPath ?? path.join(defaultDir, "zrea.sqlite");
    this.jsonFallbackPath = this.dbPath.replace(/\.sqlite$/i, ".json");

    if (this.dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    }

    const sqlite = tryOpenNodeSqlite(this.dbPath);
    if (sqlite) {
      this.db = sqlite;
      this.backend = "node:sqlite";
      this.initSchema();
    } else {
      this.backend = "json-fallback";
      this.fallbackState = this.loadFallbackState();
    }
  }

  private initSchema(): void {
    if (!this.db) return;
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        target TEXT NOT NULL,
        target_hash TEXT NOT NULL,
        target_type TEXT NOT NULL,
        frameworks_json TEXT NOT NULL,
        detected_sdks_json TEXT NOT NULL,
        entry_points_json TEXT NOT NULL,
        available_engines_json TEXT NOT NULL,
        recommended_queries_json TEXT NOT NULL,
        warnings_json TEXT NOT NULL,
        clean_room INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_hash ON sessions(target_hash, clean_room);

      CREATE TABLE IF NOT EXISTS artifacts (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        location TEXT NOT NULL,
        summary TEXT NOT NULL,
        content TEXT,
        evidence TEXT NOT NULL,
        metadata_json TEXT,
        FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_artifacts_session_kind ON artifacts(session_id, kind);

      CREATE TABLE IF NOT EXISTS traces (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        mode TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        protocol TEXT NOT NULL,
        method TEXT,
        target TEXT NOT NULL,
        status INTEGER,
        request_headers_json TEXT,
        response_headers_json TEXT,
        request_body_json TEXT,
        response_body_json TEXT,
        evidence TEXT NOT NULL,
        metadata_json TEXT,
        FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_traces_session ON traces(session_id);
    `);
  }

  private loadFallbackState(): JsonFallbackState {
    if (this.dbPath !== ":memory:" && fs.existsSync(this.jsonFallbackPath)) {
      try {
        return JSON.parse(fs.readFileSync(this.jsonFallbackPath, "utf8")) as JsonFallbackState;
      } catch {
        // corrupt fallback; reinitialize cleanly
      }
    }
    return { sessions: {}, artifacts: [], traces: [] };
  }

  private persistFallbackState(): void {
    if (!this.fallbackState || this.dbPath === ":memory:") return;
    fs.mkdirSync(path.dirname(this.jsonFallbackPath), { recursive: true });
    fs.writeFileSync(this.jsonFallbackPath, JSON.stringify(this.fallbackState), "utf8");
  }

  public generateSessionId(targetHash: string): string {
    const suffix = crypto.randomBytes(3).toString("hex");
    return `sess_${targetHash.slice(0, 8)}_${suffix}`;
  }

  public findSessionByHash(targetHash: string, cleanRoom: boolean): SessionRecord | undefined {
    if (this.db) {
      const row = this.db
        .prepare("SELECT * FROM sessions WHERE target_hash = ? AND clean_room = ? ORDER BY updated_at DESC LIMIT 1")
        .get(targetHash, cleanRoom ? 1 : 0);
      return row ? this.rowToSession(row) : undefined;
    }
    if (!this.fallbackState) return undefined;
    return Object.values(this.fallbackState.sessions).find(
      (s) => s.target_hash === targetHash && s.clean_room === cleanRoom
    );
  }

  public getSession(sessionId: string): SessionRecord | undefined {
    if (this.db) {
      const row = this.db.prepare("SELECT * FROM sessions WHERE session_id = ?").get(sessionId);
      return row ? this.rowToSession(row) : undefined;
    }
    return this.fallbackState?.sessions[sessionId];
  }

  public listSessions(): SessionRecord[] {
    if (this.db) {
      const rows = this.db.prepare("SELECT * FROM sessions ORDER BY updated_at DESC").all();
      return rows.map((r) => this.rowToSession(r));
    }
    if (!this.fallbackState) return [];
    return Object.values(this.fallbackState.sessions).sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  }

  public upsertSession(session: SessionRecord): void {
    if (this.db) {
      this.db
        .prepare(
          `INSERT INTO sessions (
            session_id, target, target_hash, target_type,
            frameworks_json, detected_sdks_json, entry_points_json,
            available_engines_json, recommended_queries_json, warnings_json,
            clean_room, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(session_id) DO UPDATE SET
            target = excluded.target,
            target_hash = excluded.target_hash,
            target_type = excluded.target_type,
            frameworks_json = excluded.frameworks_json,
            detected_sdks_json = excluded.detected_sdks_json,
            entry_points_json = excluded.entry_points_json,
            available_engines_json = excluded.available_engines_json,
            recommended_queries_json = excluded.recommended_queries_json,
            warnings_json = excluded.warnings_json,
            clean_room = excluded.clean_room,
            updated_at = excluded.updated_at`
        )
        .run(
          session.session_id,
          session.target,
          session.target_hash,
          session.target_type,
          JSON.stringify(session.frameworks),
          JSON.stringify(session.detected_sdks),
          JSON.stringify(session.entry_points),
          JSON.stringify(session.available_engines),
          JSON.stringify(session.recommended_queries),
          JSON.stringify(session.warnings),
          session.clean_room ? 1 : 0,
          session.created_at,
          session.updated_at
        );
      return;
    }
    if (this.fallbackState) {
      this.fallbackState.sessions[session.session_id] = session;
      this.persistFallbackState();
    }
  }

  public replaceArtifacts(sessionId: string, artifacts: ArtifactRecord[]): void {
    if (this.db) {
      this.db.prepare("DELETE FROM artifacts WHERE session_id = ?").run(sessionId);
      this.addArtifacts(artifacts);
      return;
    }
    if (this.fallbackState) {
      this.fallbackState.artifacts = this.fallbackState.artifacts.filter((a) => a.session_id !== sessionId);
      this.addArtifacts(artifacts);
    }
  }

  public addArtifacts(artifacts: ArtifactRecord[]): void {
    if (artifacts.length === 0) return;
    if (this.db) {
      const stmt = this.db.prepare(
        `INSERT OR REPLACE INTO artifacts (
          id, session_id, kind, name, location, summary, content, evidence, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const art of artifacts) {
        const id =
          art.id ??
          `art_${crypto
            .createHash("sha1")
            .update(`${art.session_id}:${art.kind}:${art.name}:${art.location}`)
            .digest("hex")
            .slice(0, 12)}`;
        stmt.run(
          id,
          art.session_id,
          art.kind,
          art.name,
          art.location,
          art.summary,
          art.content ?? null,
          art.evidence,
          art.metadata ? JSON.stringify(art.metadata) : null
        );
      }
      return;
    }
    if (this.fallbackState) {
      for (const art of artifacts) {
        const id =
          art.id ??
          `art_${crypto
            .createHash("sha1")
            .update(`${art.session_id}:${art.kind}:${art.name}:${art.location}`)
            .digest("hex")
            .slice(0, 12)}`;
        const idx = this.fallbackState.artifacts.findIndex((a) => a.id === id);
        const record = { ...art, id };
        if (idx >= 0) {
          this.fallbackState.artifacts[idx] = record;
        } else {
          this.fallbackState.artifacts.push(record);
        }
      }
      this.persistFallbackState();
    }
  }

  public getArtifacts(sessionId: string, kind?: QueryKind): Array<ArtifactRecord & { id: string }> {
    if (this.db) {
      const rows = kind
        ? this.db.prepare("SELECT * FROM artifacts WHERE session_id = ? AND kind = ? ORDER BY name ASC").all(sessionId, kind)
        : this.db.prepare("SELECT * FROM artifacts WHERE session_id = ? ORDER BY kind ASC, name ASC").all(sessionId);
      return rows.map((r) => ({
        id: String(r.id),
        session_id: String(r.session_id),
        kind: String(r.kind) as QueryKind,
        name: String(r.name),
        location: String(r.location),
        summary: String(r.summary),
        content: r.content !== null && r.content !== undefined ? String(r.content) : undefined,
        evidence: String(r.evidence) as ArtifactRecord["evidence"],
        metadata: r.metadata_json ? (JSON.parse(String(r.metadata_json)) as Record<string, unknown>) : undefined
      }));
    }
    if (!this.fallbackState) return [];
    return this.fallbackState.artifacts
      .filter((a) => a.session_id === sessionId && (!kind || a.kind === kind))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  public addTraceEvents(events: TraceEventRecord[]): void {
    if (events.length === 0) return;
    if (this.db) {
      const stmt = this.db.prepare(
        `INSERT OR REPLACE INTO traces (
          id, session_id, mode, timestamp, protocol, method, target, status,
          request_headers_json, response_headers_json, request_body_json, response_body_json,
          evidence, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const ev of events) {
        stmt.run(
          ev.id,
          ev.session_id,
          ev.mode,
          ev.timestamp,
          ev.protocol,
          ev.method ?? null,
          ev.target,
          ev.status ?? null,
          ev.request_headers ? JSON.stringify(ev.request_headers) : null,
          ev.response_headers ? JSON.stringify(ev.response_headers) : null,
          ev.request_body !== undefined ? JSON.stringify(ev.request_body) : null,
          ev.response_body !== undefined ? JSON.stringify(ev.response_body) : null,
          ev.evidence,
          ev.metadata ? JSON.stringify(ev.metadata) : null
        );
      }
      return;
    }
    if (this.fallbackState) {
      this.fallbackState.traces.push(...events);
      this.persistFallbackState();
    }
  }

  public getTraceEvents(sessionId: string): TraceEventRecord[] {
    if (this.db) {
      const rows = this.db
        .prepare("SELECT * FROM traces WHERE session_id = ? ORDER BY timestamp ASC")
        .all(sessionId);
      return rows.map((r) => ({
        id: String(r.id),
        session_id: String(r.session_id),
        mode: String(r.mode) as TraceEventRecord["mode"],
        timestamp: String(r.timestamp),
        protocol: String(r.protocol) as TraceEventRecord["protocol"],
        method: r.method ? String(r.method) : undefined,
        target: String(r.target),
        status: typeof r.status === "number" ? r.status : undefined,
        request_headers: r.request_headers_json ? (JSON.parse(String(r.request_headers_json)) as Record<string, string>) : undefined,
        response_headers: r.response_headers_json ? (JSON.parse(String(r.response_headers_json)) as Record<string, string>) : undefined,
        request_body: r.request_body_json ? JSON.parse(String(r.request_body_json)) : undefined,
        response_body: r.response_body_json ? JSON.parse(String(r.response_body_json)) : undefined,
        evidence: String(r.evidence) as TraceEventRecord["evidence"],
        metadata: r.metadata_json ? (JSON.parse(String(r.metadata_json)) as Record<string, unknown>) : undefined
      }));
    }
    if (!this.fallbackState) return [];
    return this.fallbackState.traces.filter((t) => t.session_id === sessionId);
  }

  public close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  private rowToSession(row: Record<string, unknown>): SessionRecord {
    return {
      session_id: String(row.session_id),
      target: String(row.target),
      target_hash: String(row.target_hash),
      target_type: String(row.target_type) as SessionRecord["target_type"],
      frameworks: JSON.parse(String(row.frameworks_json)) as string[],
      detected_sdks: JSON.parse(String(row.detected_sdks_json)) as string[],
      entry_points: JSON.parse(String(row.entry_points_json)) as SessionRecord["entry_points"],
      available_engines: JSON.parse(String(row.available_engines_json)) as string[],
      recommended_queries: JSON.parse(String(row.recommended_queries_json)) as string[],
      warnings: JSON.parse(String(row.warnings_json)) as string[],
      clean_room: Boolean(row.clean_room),
      created_at: String(row.created_at),
      updated_at: String(row.updated_at)
    };
  }
}
