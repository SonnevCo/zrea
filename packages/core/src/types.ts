export type TargetType =
  | "web"
  | "chrome_extension"
  | "electron"
  | "tauri"
  | "android_apk"
  | "dotnet"
  | "unity_il2cpp"
  | "flutter"
  | "native_pe"
  | "native_elf"
  | "native_macho"
  | "wasm"
  | "firmware"
  | "unknown";

export type EvidenceTag = "seen" | "inferred" | "unknown";

export type QueryKind =
  | "symbols"
  | "strings"
  | "ast"
  | "decompile"
  | "call_graph"
  | "ipc"
  | "endpoints"
  | "configs"
  | "manifest"
  | "sdk_usage";

export type TraceMode = "web_cdp" | "electron_ipc" | "http_proxy" | "frida";

export type DiffFocus =
  | "endpoints"
  | "feature_flags"
  | "ipc"
  | "symbols"
  | "sdks"
  | "permissions"
  | "security";

export type VerifyMode = "generate_spec" | "generate_mock" | "diff_test";

// 1. Sub-second target fingerprinting & architecture X-ray
export interface ProbeInput {
  target: string; // Local file/dir path, app bundle, APK, or URL
  goal?: string; // Optional investigation focus (e.g., "auth flow", "IPC handlers")
  clean_room?: boolean; // If true, restrict outputs to abstract behavioral specs/metadata
}

export interface EntryPoint {
  path: string;
  kind: string;
  evidence: "seen" | "inferred";
}

export interface ProbeOutput {
  session_id: string;
  target_type: TargetType;
  frameworks: string[];
  detected_sdks: string[];
  entry_points: EntryPoint[];
  available_engines: string[];
  recommended_queries: string[];
  warnings?: string[];
  cached?: boolean;
  target_hash?: string;
  clean_room?: boolean;
}

// 2. Token-budgeted paging over indexed artifacts
export interface QueryInput {
  session_id: string;
  kind: QueryKind;
  selector: string; // Regex, symbol name, route prefix, or file/chunk selector
  cursor?: string; // Deterministic pagination cursor
  max_tokens?: number; // Hard cap enforced server-side (default 1500, hard max 4000)
  clean_room?: boolean; // Strips verbatim code/pseudocode; returns behavioral summary only
}

export interface QueryItem {
  id: string;
  kind: QueryKind;
  name: string;
  location: string;
  summary: string;
  evidence: EvidenceTag;
  content?: string;
  metadata?: Record<string, unknown>;
}

export interface QueryOutput {
  session_id: string;
  kind: QueryKind;
  selector: string;
  items: QueryItem[];
  total_matched: number;
  returned_count: number;
  next_cursor?: string;
  truncated: boolean;
  estimated_tokens: number;
  max_tokens: number;
  clean_room: boolean;
  redacted: boolean;
  warnings?: string[];
}

// 3. Zero-friction runtime & network/IPC capture
export interface TraceInput {
  session_id: string;
  mode: TraceMode;
  url_or_launch?: string;
  filter?: string; // Domain, endpoint, IPC channel, or hook pattern
  duration_sec?: number; // Bounded capture window
  redact?: boolean; // Default true: scrub JWTs, API keys, cookies, emails, PII locally
}

export interface TraceEventRecord {
  id: string;
  session_id: string;
  mode: TraceMode;
  timestamp: string;
  protocol: "http" | "websocket" | "ipc" | "runtime";
  method?: string;
  target: string;
  status?: number;
  request_headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  request_body?: unknown;
  response_body?: unknown;
  evidence: EvidenceTag;
  metadata?: Record<string, unknown>;
}

export interface TraceOutput {
  session_id: string;
  mode: TraceMode;
  captured_count: number;
  events: TraceEventRecord[];
  discovered_endpoints: string[];
  redacted: boolean;
  redaction_summary: Record<string, number>;
  warnings?: string[];
}

// 4. Cross-version behavioral diffing
export interface DiffInput {
  target_a: string; // Baseline version (path, APK, extension, bundle, or session_id)
  target_b: string; // New version
  focus?: DiffFocus[];
  max_tokens?: number;
}

export interface DiffEntry {
  category: DiffFocus;
  change: "added" | "removed" | "modified";
  key: string;
  before?: unknown;
  after?: unknown;
  summary: string;
  evidence: EvidenceTag;
}

export interface DiffOutput {
  session_a: string;
  session_b: string;
  target_a: string;
  target_b: string;
  focus: DiffFocus[];
  summary: {
    added: number;
    removed: number;
    modified: number;
    total: number;
  };
  changes: DiffEntry[];
  truncated: boolean;
  estimated_tokens: number;
  warnings?: string[];
}

// 5. Clean-room spec, local mock/RL sandbox & differential parity verification
export interface VerifyInput {
  session_id: string;
  mode: VerifyMode;
  rebuild_cmd?: string; // Command or local server URL for differential testing
  output_dir?: string; // Where to write OpenAPI/Zod schemas, mock server, or test vectors
}

export interface DiffTestCaseResult {
  id: string;
  name: string;
  method: string;
  path: string;
  passed: boolean;
  expected_status: number;
  actual_status?: number;
  differences: string[];
  latency_ms: number;
}

export interface VerifyOutput {
  session_id: string;
  mode: VerifyMode;
  output_dir: string;
  generated_files: string[];
  clean_room_verified: boolean;
  summary: string;
  parity_report?: {
    total: number;
    passed: number;
    failed: number;
    pass_rate: number;
    cases: DiffTestCaseResult[];
  };
  warnings?: string[];
}

export interface ArtifactRecord {
  id?: string;
  session_id: string;
  kind: QueryKind;
  name: string;
  location: string;
  summary: string;
  content?: string;
  evidence: EvidenceTag;
  metadata?: Record<string, unknown>;
}

export interface SessionRecord {
  session_id: string;
  target: string;
  target_hash: string;
  target_type: TargetType;
  frameworks: string[];
  detected_sdks: string[];
  entry_points: EntryPoint[];
  available_engines: string[];
  recommended_queries: string[];
  warnings: string[];
  clean_room: boolean;
  created_at: string;
  updated_at: string;
}

export interface ScopeConfig {
  allowlist?: string[];
  denylist?: string[];
  allowRemoteUrls?: boolean;
  defaultRedact?: boolean;
  defaultMaxTokens?: number;
  daemonPort?: number;
  externalEngineTimeoutMs?: number;
}

export interface EngineInstallHint {
  win32: string;
  darwin: string;
  linux: string;
}

export interface EngineStatus {
  name: string;
  category: "search" | "web" | "android" | "dotnet" | "native" | "firmware" | "runtime";
  installed: boolean;
  path?: string;
  version?: string;
  optional: boolean;
  installHint: EngineInstallHint;
}

export interface AnalysisContext {
  sessionId: string;
  target: string;
  targetType: TargetType;
  goal?: string;
  cleanRoom: boolean;
  availableEngines: string[];
  timeoutMs: number;
}

export interface AnalyzerResult {
  artifacts: ArtifactRecord[];
  frameworks?: string[];
  detectedSdks?: string[];
  entryPoints?: EntryPoint[];
  recommendedQueries?: string[];
  warnings?: string[];
}

export interface AnalyzerPlugin {
  readonly id: string;
  readonly name: string;
  readonly supportedTypes: readonly TargetType[];
  canHandle(target: string, targetType: TargetType): boolean;
  analyze(ctx: AnalysisContext): Promise<AnalyzerResult>;
}
