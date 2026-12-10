import { defineConfig } from "vitest/config";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@sonnevhq/zrea-core": path.resolve(rootDir, "packages/core/src/index.ts"),
      "@sonnevhq/zrea-analyzers": path.resolve(rootDir, "packages/analyzers/src/index.ts"),
      "@sonnevhq/zrea-sandbox": path.resolve(rootDir, "packages/sandbox/src/index.ts"),
      "@sonnevhq/zrea-mcp": path.resolve(rootDir, "packages/mcp/src/index.ts"),
      "@sonnevhq/zrea": path.resolve(rootDir, "packages/cli/src/index.ts")
    }
  },
  test: {
    include: ["packages/**/*.test.ts", "bench/**/*.test.ts"],
    testTimeout: 30000,
    hookTimeout: 15000
  }
});
