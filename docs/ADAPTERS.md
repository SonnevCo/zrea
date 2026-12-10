# Writing Custom ZREA Analyzer Adapters

ZREA's core registry (`AnalyzerRegistry` in `@sonnevhq/zrea-core`) makes adding support for a new runtime, packaging format, or protocol straightforward.

## The `AnalyzerPlugin` Interface

```ts
import type { AnalysisContext, AnalyzerPlugin, AnalyzerResult, TargetType } from "@sonnevhq/zrea-core";

export class MyCustomAnalyzer implements AnalyzerPlugin {
  public readonly id = "my-custom-format";
  public readonly name = "My Custom Format Analyzer";
  public readonly supportedTypes: readonly TargetType[] = ["web", "unknown"];

  public canHandle(target: string, targetType: TargetType): boolean {
    return target.endsWith(".mybundle") || targetType === "unknown";
  }

  public async analyze(ctx: AnalysisContext): Promise<AnalyzerResult> {
    return {
      frameworks: ["MyFramework"],
      detectedSdks: [],
      entryPoints: [{ path: ctx.target, kind: "custom_entry", evidence: "seen" }],
      recommendedQueries: ["endpoints", "configs", "symbols"],
      artifacts: [
        {
          session_id: ctx.sessionId,
          kind: "endpoints",
          name: "GET /api/custom",
          location: "bundle:1",
          summary: "Observed custom route /api/custom",
          // Always respect ctx.cleanRoom: omit raw source content when true!
          content: ctx.cleanRoom ? undefined : "route('/api/custom')",
          evidence: "seen",
          metadata: { protocol: "rest", method: "GET", path: "/api/custom" }
        }
      ]
    };
  }
}
```

## Registering Your Adapter

```ts
import { ZreaEngine } from "@sonnevhq/zrea-analyzers";
import { MyCustomAnalyzer } from "./my-custom-analyzer.js";

const engine = new ZreaEngine({
  plugins: [new MyCustomAnalyzer()]
});
```

## Engineering Guidelines for Contributors
1. **Never shell-interpolate filenames or targets.** Always use `safeExecFile(command, args, { timeoutMs })` from `@sonnevhq/zrea-core`.
2. **Respect `ctx.cleanRoom`.** Omit verbatim source code / decompiled bodies when `ctx.cleanRoom === true`.
3. **Tag every finding accurately.** Use `"seen"` only for directly observed evidence, `"inferred"` for heuristics, and `"unknown"` when opaque/packed.
4. **Never fail installation if an external binary is absent.** Use `resolveBinaryOnPath()` and return a helpful `warnings` entry pointing users to `zrea doctor`.
5. **Keep outputs redaction-safe.** `@sonnevhq/zrea-core` automatically redacts stored artifacts, and adapters should also avoid loading unbounded multi-hundred-MB buffers into memory.
