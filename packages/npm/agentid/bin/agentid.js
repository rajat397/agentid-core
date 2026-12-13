#!/usr/bin/env node
// Launcher for the agentid CLI. On first run it downloads the release
// binary matching this platform from the signed GitHub release, verifies
// it against the release SHA256SUMS, caches it, and executes it. Later
// runs exec the cached binary. Node stdlib only.
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const VERSION = process.env.AGENTID_VERSION || require("../package.json").agentidVersion;
const REPO = "rajat397/agentid-core";

function platformTarget() {
  const osName = { linux: "linux", darwin: "darwin", win32: "windows" }[process.platform];
  const arch = { x64: "amd64", arm64: "arm64" }[process.arch];
  if (!osName || !arch) {
    throw new Error(`unsupported platform ${process.platform}/${process.arch}`);
  }
  return { osName, arch };
}

function get(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 5) {
      reject(new Error("too many redirects"));
      return;
    }
    https
      .get(url, { headers: { "User-Agent": "agentid-npm-launcher" } }, (res) => {
        const status = res.statusCode || 0;
        if (status >= 300 && status < 400 && res.headers.location) {
          res.resume();
          resolve(get(new URL(res.headers.location, url).toString(), redirects + 1));
          return;
        }
        if (status !== 200) {
          res.resume();
          reject(new Error(`GET ${url}: HTTP ${status}`));
          return;
        }
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => resolve(Buffer.concat(chunks)));
        res.on("error", reject);
      })
      .on("error", reject);
  });
}

async function ensureBinary() {
  const { osName, arch } = platformTarget();
  const ext = osName === "windows" ? ".exe" : "";
  const name = `agentid_${VERSION}_${osName}_${arch}${ext}`;
  const cacheDir = path.join(os.homedir(), ".agentid", "bin", VERSION);
  const binaryPath = path.join(cacheDir, "agentid" + ext);
  if (fs.existsSync(binaryPath)) {
    return binaryPath;
  }
  const base = `https://github.com/${REPO}/releases/download/${VERSION}`;
  const [binary, sums] = await Promise.all([get(`${base}/${name}`), get(`${base}/SHA256SUMS`)]);
  const line = sums
    .toString("utf8")
    .split("\n")
    .find((row) => row.trim().endsWith(name));
  if (!line) {
    throw new Error(`SHA256SUMS has no entry for ${name}`);
  }
  const expected = line.trim().split(/\s+/)[0];
  const actual = crypto.createHash("sha256").update(binary).digest("hex");
  if (actual !== expected) {
    throw new Error(`checksum mismatch for ${name}: expected ${expected}, got ${actual}`);
  }
  fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const tmp = binaryPath + ".tmp";
  fs.writeFileSync(tmp, binary, { mode: 0o755 });
  fs.renameSync(tmp, binaryPath);
  return binaryPath;
}

ensureBinary()
  .then((binaryPath) => {
    const result = spawnSync(binaryPath, process.argv.slice(2), { stdio: "inherit" });
    process.exit(result.status === null ? 1 : result.status);
  })
  .catch((error) => {
    console.error("agentid: " + error.message);
    process.exit(1);
  });
