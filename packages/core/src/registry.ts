import { createRequire } from "node:module";
import type { AnalyzerPlugin, EngineStatus, TargetType } from "./types.js";
import { resolveBinaryOnPath } from "./scope.js";

const require = createRequire(import.meta.url);

interface EngineSpec {
  name: string;
  category: EngineStatus["category"];
  binaries: string[];
  npmPackage?: string;
  optional: boolean;
  installHint: EngineStatus["installHint"];
}

const ENGINE_SPECS: EngineSpec[] = [
  {
    name: "ripgrep",
    category: "search",
    binaries: ["rg"],
    optional: true,
    installHint: {
      win32: "winget install BurntSushi.ripgrep.MSVC",
      darwin: "brew install ripgrep",
      linux: "sudo apt install ripgrep"
    }
  },
  {
    name: "playwright",
    category: "web",
    binaries: ["playwright"],
    npmPackage: "playwright",
    optional: true,
    installHint: {
      win32: "npm install -D playwright && npx playwright install chromium",
      darwin: "npm install -D playwright && npx playwright install chromium",
      linux: "npm install -D playwright && npx playwright install chromium"
    }
  },
  {
    name: "jadx",
    category: "android",
    binaries: ["jadx"],
    optional: true,
    installHint: {
      win32: "winget install Skylot.jadx",
      darwin: "brew install jadx",
      linux: "sudo apt install jadx  # or download portable release from github.com/skylot/jadx"
    }
  },
  {
    name: "apktool",
    category: "android",
    binaries: ["apktool"],
    optional: true,
    installHint: {
      win32: "choco install apktool  # or download apktool.jar from apktool.org",
      darwin: "brew install apktool",
      linux: "sudo apt install apktool"
    }
  },
  {
    name: "ilspycmd",
    category: "dotnet",
    binaries: ["ilspycmd"],
    optional: true,
    installHint: {
      win32: "dotnet tool install -g ilspycmd",
      darwin: "dotnet tool install -g ilspycmd",
      linux: "dotnet tool install -g ilspycmd"
    }
  },
  {
    name: "Il2CppDumper",
    category: "dotnet",
    binaries: ["Il2CppDumper", "Cpp2IL"],
    optional: true,
    installHint: {
      win32: "Download portable release from github.com/Perfare/Il2CppDumper or SamboyCoding/Cpp2IL",
      darwin: "Download portable release from github.com/SamboyCoding/Cpp2IL",
      linux: "Download portable release from github.com/SamboyCoding/Cpp2IL"
    }
  },
  {
    name: "rizin",
    category: "native",
    binaries: ["rizin", "r2"],
    optional: true,
    installHint: {
      win32: "winget install Rizin.Rizin",
      darwin: "brew install rizin",
      linux: "sudo apt install rizin"
    }
  },
  {
    name: "llvm-objdump",
    category: "native",
    binaries: ["llvm-objdump", "objdump"],
    optional: true,
    installHint: {
      win32: "winget install LLVM.LLVM",
      darwin: "brew install llvm",
      linux: "sudo apt install llvm"
    }
  },
  {
    name: "ghidra",
    category: "native",
    binaries: ["analyzeHeadless", "analyzeHeadless.bat", "ghidraRun"],
    optional: true,
    installHint: {
      win32: "Download portable Ghidra ZIP from github.com/NationalSecurityAgency/ghidra and set GHIDRA_HOME",
      darwin: "brew install --cask ghidra",
      linux: "Download Ghidra release from github.com/NationalSecurityAgency/ghidra and set GHIDRA_HOME"
    }
  },
  {
    name: "binwalk",
    category: "firmware",
    binaries: ["binwalk"],
    optional: true,
    installHint: {
      win32: "cargo install binwalk  # or run inside WSL: sudo apt install binwalk",
      darwin: "brew install binwalk",
      linux: "sudo apt install binwalk"
    }
  },
  {
    name: "tshark",
    category: "firmware",
    binaries: ["tshark"],
    optional: true,
    installHint: {
      win32: "winget install WiresharkFoundation.Wireshark",
      darwin: "brew install wireshark",
      linux: "sudo apt install tshark"
    }
  },
  {
    name: "mitmproxy",
    category: "runtime",
    binaries: ["mitmdump", "mitmproxy"],
    optional: true,
    installHint: {
      win32: "winget install mitmproxy.mitmproxy",
      darwin: "brew install mitmproxy",
      linux: "sudo apt install mitmproxy"
    }
  },
  {
    name: "frida",
    category: "runtime",
    binaries: ["frida", "frida-trace"],
    optional: true,
    installHint: {
      win32: "pip install frida-tools",
      darwin: "pip install frida-tools",
      linux: "pip install frida-tools"
    }
  }
];

function isNpmPackageResolvable(pkg: string): string | undefined {
  try {
    return require.resolve(pkg);
  } catch {
    return undefined;
  }
}

let cachedEngines: { timestamp: number; results: EngineStatus[] } | null = null;
const ENGINE_CACHE_TTL_MS = 60_000;

export function detectInstalledEngines(forceRefresh = false): EngineStatus[] {
  if (!forceRefresh && cachedEngines && Date.now() - cachedEngines.timestamp < ENGINE_CACHE_TTL_MS) {
    return cachedEngines.results;
  }

  const results: EngineStatus[] = [];

  // Always include ZREA's zero-dependency built-in static engines
  results.push({
    name: "zrea-static-core",
    category: "native",
    installed: true,
    path: "built-in",
    version: "0.1.0",
    optional: false,
    installHint: {
      win32: "Built into @sonnevhq/zrea-core",
      darwin: "Built into @sonnevhq/zrea-core",
      linux: "Built into @sonnevhq/zrea-core"
    }
  });

  for (const spec of ENGINE_SPECS) {
    let foundPath = resolveBinaryOnPath(spec.binaries);
    if (!foundPath && spec.name === "ghidra" && process.env.GHIDRA_HOME) {
      foundPath = resolveBinaryOnPath([
        `${process.env.GHIDRA_HOME}/support/analyzeHeadless.bat`,
        `${process.env.GHIDRA_HOME}/support/analyzeHeadless`
      ]);
    }
    if (!foundPath && spec.npmPackage) {
      foundPath = isNpmPackageResolvable(spec.npmPackage);
    }

    results.push({
      name: spec.name,
      category: spec.category,
      installed: Boolean(foundPath),
      path: foundPath,
      optional: spec.optional,
      installHint: spec.installHint
    });
  }

  cachedEngines = { timestamp: Date.now(), results };
  return results;
}

export function getInstallHintForCurrentOS(status: EngineStatus): string {
  if (process.platform === "win32") return status.installHint.win32;
  if (process.platform === "darwin") return status.installHint.darwin;
  return status.installHint.linux;
}

export class AnalyzerRegistry {
  private readonly plugins = new Map<string, AnalyzerPlugin>();

  public register(plugin: AnalyzerPlugin): void {
    this.plugins.set(plugin.id, plugin);
  }

  public unregister(id: string): void {
    this.plugins.delete(id);
  }

  public list(): AnalyzerPlugin[] {
    return Array.from(this.plugins.values());
  }

  public resolveFor(target: string, targetType: TargetType): AnalyzerPlugin[] {
    return this.list().filter((p) => p.canHandle(target, targetType));
  }
}
