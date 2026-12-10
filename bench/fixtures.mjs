import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { createAsarArchive } from "../packages/analyzers/dist/index.js";

/**
 * Minimal pure-JS ZIP writer so we can create valid synthetic APK fixtures with zero external tools.
 */
function buildZipBuffer(files) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(file.name, "utf8");
    const dataBuf = Buffer.isBuffer(file.content) ? file.content : Buffer.from(file.content, "utf8");
    const compressed = zlib.deflateRawSync(dataBuf);

    // Local File Header (30 bytes + name)
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(8, 8); // deflate
    local.writeUInt32LE(0, 14); // crc32 omitted for lightweight synthetic fixture
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(dataBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);

    localParts.push(local, nameBuf, compressed);

    // Central Directory Header (46 bytes + name)
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(dataBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);

    centralParts.push(central, nameBuf);
    offset += local.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

/**
 * Generates reproducible synthetic fixtures across all major ZREA target stacks.
 */
export async function generateAllFixtures(baseDir) {
  fs.mkdirSync(baseDir, { recursive: true });

  // 1. Synthetic Electron App (.asar)
  const electronSrc = path.join(baseDir, "electron-src");
  fs.mkdirSync(electronSrc, { recursive: true });
  fs.writeFileSync(
    path.join(electronSrc, "package.json"),
    JSON.stringify({ name: "acme-desktop", version: "2.4.0", main: "main.js", dependencies: { electron: "^32.1.0" } }, null, 2)
  );
  fs.writeFileSync(
    path.join(electronSrc, "main.js"),
    `const { app, BrowserWindow, ipcMain } = require("electron");
const Sentry = require("@sentry/electron");
Sentry.init({ dsn: "https://public@sentry.io/12345" });
function createWindow() {
  const win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: { preload: "preload.js", contextIsolation: true, nodeIntegration: false, sandbox: true }
  });
  return win;
}
ipcMain.handle("workspace:list", async () => [{ id: "ws_1", name: "Core" }]);
ipcMain.handle("workspace:create", async (_e, data) => ({ id: "ws_2", ...data }));
ipcMain.handle("billing:checkout", async () => ({ url: "https://js.stripe.com/v3/" }));
ipcMain.on("telemetry:event", (_e, ev) => ev);
`
  );
  fs.writeFileSync(
    path.join(electronSrc, "preload.js"),
    `const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("acmeBridge", {
  listWorkspaces: () => ipcRenderer.invoke("workspace:list"),
  createWorkspace: (payload) => ipcRenderer.invoke("workspace:create", payload),
  openCheckout: () => ipcRenderer.invoke("billing:checkout"),
  track: (ev) => ipcRenderer.send("telemetry:event", ev)
});
`
  );
  fs.writeFileSync(
    path.join(electronSrc, "renderer.js"),
    `const FEATURE_FLAGS = { local_sync: true, ai_canvas: false };
async function boot() {
  await fetch("/api/v1/workspaces", { method: "GET" });
  await fetch("/api/v1/workspaces", { method: "POST" });
  posthog.capture("desktop_boot");
}
`
  );
  const electronAsar = path.join(baseDir, "acme-desktop.asar");
  await createAsarArchive(electronSrc, electronAsar);

  // 2. Synthetic Web / Next.js Minified Bundle v1 & v2 (for probe, query, redaction, diff & clean-room verify)
  const webV1 = path.join(baseDir, "web-v1");
  const webV2 = path.join(baseDir, "web-v2");
  fs.mkdirSync(webV1, { recursive: true });
  fs.mkdirSync(webV2, { recursive: true });

  // Pad bundle with realistic minified boilerplate to demonstrate token-budget slicing vs naive file dump
  const padding = Array.from({ length: 120 }, (_, i) => `function _chunkHelper_${i}(a){return a+${i};}`).join("");

  const fakeJwt = ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiJ1c2VyXzEifQ", "fakeSig1234567890"].join(".");
  const fakeKey = ["sk", "test", "1234567890abcdefghijkl"].join("_");

  fs.writeFileSync(
    path.join(webV1, "app.v1.min.js"),
    `window.__NEXT_DATA__={buildId:"v1"};${padding}const FEATURE_FLAGS={dark_mode:true,legacy_csv_export:true,stripe_checkout:true};async function initV1(){const demoJwt="${fakeJwt}";const key="${fakeKey}";await fetch("/api/v1/projects",{method:"GET"});await fetch("/api/v1/projects",{method:"POST"});await fetch("/api/v1/export/csv",{method:"POST"});trpc.project.list.useQuery();const q="query GetProjects { projects { id name } }";const ws=new WebSocket("wss://sync.acme.test/v1");mixpanel.track("v1_boot");return {demoJwt,key,q,ws};}`
  );

  fs.writeFileSync(
    path.join(webV2, "app.v2.min.js"),
    `window.__NEXT_DATA__={buildId:"v2"};${padding}const FEATURE_FLAGS={dark_mode:true,stripe_checkout:true,ai_copilot_v2:true,realtime_collab:true};async function initV2(){await fetch("/api/v1/projects",{method:"GET"});await fetch("/api/v1/projects",{method:"POST"});await fetch("/api/v2/copilot/run",{method:"POST"});await fetch("/api/v2/collab/rooms",{method:"GET"});trpc.project.list.useQuery();trpc.copilot.stream.useMutation();const q="query GetProjectsV2 { projects { id name aiEnabled } }";const ws=new WebSocket("wss://sync.acme.test/v2");posthog.capture("v2_boot");return {q,ws};}`
  );

  // 3. Synthetic Chrome Extension MV3
  const chromeExt = path.join(baseDir, "chrome-ext");
  fs.mkdirSync(chromeExt, { recursive: true });
  fs.writeFileSync(
    path.join(chromeExt, "manifest.json"),
    JSON.stringify(
      {
        manifest_version: 3,
        name: "Acme Clipper",
        version: "1.2.0",
        permissions: ["storage", "tabs", "activeTab"],
        host_permissions: ["https://api.acme.test/*"],
        background: { service_worker: "background.js" }
      },
      null,
      2
    )
  );
  fs.writeFileSync(
    path.join(chromeExt, "background.js"),
    `async function syncClip(data){await fetch("/api/v1/clips",{method:"POST"});}Sentry.init({dsn:"https://abc@sentry.io/1"});`
  );

  // 4. Synthetic Android APK (ZIP with AndroidManifest.xml, classes.dex, Hermes .so)
  const apkPath = path.join(baseDir, "acme-mobile.apk");
  const apkZip = buildZipBuffer([
    {
      name: "AndroidManifest.xml",
      content: `<manifest package="com.acme.mobile"><uses-permission android:name="android.permission.INTERNET"/><uses-permission android:name="android.permission.CAMERA"/><activity android:name="com.acme.mobile.MainActivity"/></manifest>`
    },
    {
      name: "classes.dex",
      content: `dex\n035\0com.acme.mobile https://api.acme.test/mobile/v1 firebaseapp.com posthog.capture`
    },
    {
      name: "lib/arm64-v8a/libhermes.so",
      content: Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00])
    }
  ]);
  fs.writeFileSync(apkPath, apkZip);

  // 5. Synthetic WASM & ELF native fixtures
  const wasmPath = path.join(baseDir, "crypto_core.wasm");
  fs.writeFileSync(
    wasmPath,
    Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x07, 0x0b, 0x01, 0x07,
      ...Buffer.from("hashBuf", "utf8"),
      0x00, 0x00
    ])
  );

  return {
    electronAsar,
    webV1,
    webV2,
    chromeExt,
    apkPath,
    wasmPath
  };
}
