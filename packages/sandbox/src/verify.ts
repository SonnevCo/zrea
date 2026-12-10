import os from "node:os";
import path from "node:path";
import type { VerifyInput, VerifyOutput } from "@sonnevhq/zrea-core";
import type { ZreaEngine } from "@sonnevhq/zrea-analyzers";
import { exportCleanRoomSpec } from "./clean-room.js";
import { generateStatefulMockServer } from "./mock-generator.js";
import { inferApiSchemas } from "./schema-inferrer.js";
import { executeDifferentialTests } from "./diff-tester.js";

export async function runVerify(engine: ZreaEngine, input: VerifyInput): Promise<VerifyOutput> {
  const session = engine.store.getSession(input.session_id);
  if (!session) {
    throw new Error(`Unknown session_id "${input.session_id}". Run probe() first.`);
  }

  const artifacts = engine.store.getArtifacts(input.session_id);
  const traces = engine.store.getTraceEvents(input.session_id);
  const outputDir = path.resolve(
    input.output_dir ?? path.join(os.tmpdir(), "zrea-verify", session.session_id)
  );

  if (input.mode === "generate_spec") {
    const res = exportCleanRoomSpec(session, artifacts, traces, outputDir);
    return {
      session_id: session.session_id,
      mode: "generate_spec",
      output_dir: outputDir,
      generated_files: res.generatedFiles,
      clean_room_verified: res.cleanRoomVerified,
      summary: `Generated clean-room behavioral spec (${res.schemas.endpoints.length} endpoints, ${res.schemas.testVectors.length} I/O vectors) in ${outputDir}.`
    };
  }

  if (input.mode === "generate_mock") {
    const res = generateStatefulMockServer(session, artifacts, traces, outputDir);
    return {
      session_id: session.session_id,
      mode: "generate_mock",
      output_dir: outputDir,
      generated_files: res.generatedFiles,
      clean_room_verified: res.cleanRoomVerified,
      summary: `Generated runnable stateful local mock server at ${res.serverFile} (run with: node "${res.serverFile}").`
    };
  }

  // mode === "diff_test"
  if (!input.rebuild_cmd) {
    throw new Error('verify(mode="diff_test") requires rebuild_cmd (either a local server URL like http://127.0.0.1:4000 or a launch command).');
  }
  const schemas = inferApiSchemas(session, artifacts, traces);
  const report = await executeDifferentialTests(schemas.testVectors, input.rebuild_cmd, outputDir);

  return {
    session_id: session.session_id,
    mode: "diff_test",
    output_dir: outputDir,
    generated_files: report.reportFile ? [report.reportFile] : [],
    clean_room_verified: true,
    summary: `Differential parity test: ${report.passed}/${report.total} passed (${report.pass_rate}%).`,
    parity_report: {
      total: report.total,
      passed: report.passed,
      failed: report.failed,
      pass_rate: report.pass_rate,
      cases: report.cases
    }
  };
}
