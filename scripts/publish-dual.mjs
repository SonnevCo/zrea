#!/usr/bin/env node
/**
 * Copies skill/SKILL.md, LICENSE, and README.md into publishable packages and
 * optionally prepares scoped @sonnevco/* package manifests for GitHub Packages
 * without mutating public npm package names permanently.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const packages = ["core", "analyzers", "sandbox", "mcp", "cli"];

function syncSharedFiles() {
  const licenseSrc = path.join(rootDir, "LICENSE");
  const readmeSrc = path.join(rootDir, "README.md");
  const skillSrc = path.join(rootDir, "skill", "SKILL.md");

  for (const pkg of packages) {
    const pkgDir = path.join(rootDir, "packages", pkg);
    fs.copyFileSync(licenseSrc, path.join(pkgDir, "LICENSE"));
    if (pkg === "cli") {
      const cliReadme = fs
        .readFileSync(readmeSrc, "utf8")
        .replaceAll("docs/assets/", "https://raw.githubusercontent.com/SonnevCo/zrea/main/docs/assets/");
      fs.writeFileSync(path.join(pkgDir, "README.md"), cliReadme, "utf8");
      const cliSkillDir = path.join(pkgDir, "skill");
      fs.mkdirSync(cliSkillDir, { recursive: true });
      fs.copyFileSync(skillSrc, path.join(cliSkillDir, "SKILL.md"));
    }
  }
  console.log("Synced LICENSE, README.md, and skill/SKILL.md into workspace packages.");
}

function stageGitHubPackages(stagingDir) {
  fs.rmSync(stagingDir, { recursive: true, force: true });
  fs.mkdirSync(stagingDir, { recursive: true });

  const nameMap = {
    "@sonnevhq/zrea-core": "@sonnevco/zrea-core",
    "@sonnevhq/zrea-analyzers": "@sonnevco/zrea-analyzers",
    "@sonnevhq/zrea-sandbox": "@sonnevco/zrea-sandbox",
    "@sonnevhq/zrea-mcp": "@sonnevco/zrea-mcp",
    "@sonnevhq/zrea": "@sonnevco/zrea"
  };

  const versionMap = {};
  for (const pkg of packages) {
    const pJson = JSON.parse(fs.readFileSync(path.join(rootDir, "packages", pkg, "package.json"), "utf8"));
    versionMap[pJson.name] = pJson.version;
  }

  for (const pkg of packages) {
    const srcDir = path.join(rootDir, "packages", pkg);
    const dstDir = path.join(stagingDir, pkg);
    fs.cpSync(srcDir, dstDir, {
      recursive: true,
      filter: (src) => !src.includes("node_modules") && !src.endsWith(".test.ts")
    });

    const pkgJsonPath = path.join(dstDir, "package.json");
    const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
    pkgJson.name = nameMap[pkgJson.name] ?? pkgJson.name;
    pkgJson.publishConfig = {
      registry: "https://npm.pkg.github.com",
      access: "public"
    };
    if (pkgJson.dependencies) {
      const updatedDeps = {};
      for (const [dep, ver] of Object.entries(pkgJson.dependencies)) {
        const mappedName = nameMap[dep] ?? dep;
        updatedDeps[mappedName] = ver === "workspace:*" ? `^${versionMap[dep] ?? pkgJson.version}` : ver;
      }
      pkgJson.dependencies = updatedDeps;
    }
    fs.writeFileSync(pkgJsonPath, JSON.stringify(pkgJson, null, 2) + "\n", "utf8");
  }
  console.log(`Staged @sonnevco/* packages for GitHub Packages in ${stagingDir}`);
}

const mode = process.argv[2] ?? "sync";
syncSharedFiles();
if (mode === "stage-gh") {
  stageGitHubPackages(path.join(rootDir, ".gh-packages-stage"));
}
