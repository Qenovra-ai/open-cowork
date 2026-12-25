#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";

/**
 * OpenCowork Desktop Distribution Packager (zero external deps).
 *
 * Produces ready-to-upload release artifacts under `dist/packages/`:
 *   - opencowork_<version>_amd64.deb (Linux Debian/Ubuntu desktop package)
 *   - opencowork-desktop-<version>-linux-amd64.tar.gz (Linux portable app bundle)
 *   - opencowork-desktop-<version>-windows-amd64.zip (Windows portable app bundle)
 *   - opencowork-desktop-<version>-darwin-arm64.tar.gz (macOS portable app bundle)
 *   - opencowork-sidecar-<version>.tar.gz / .zip (zero-flag Node 22 sidecar)
 *   - opencowork-egress-proxy-* (static Go binaries for Linux/macOS/Windows)
 *   - opencowork-broker-* (compiled Rust host broker executable)
 *   - SHA256SUMS.txt
 */
const ROOT = resolve(process.cwd());
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const VERSION = pkg.version;
const OUT = join(ROOT, "dist", "packages");
const STAGE = join(ROOT, "dist", ".stage");
const SIDECAR_DIR = join(ROOT, "dist", "sidecar");

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { stdio: "inherit", ...opts });
  if (res.status !== 0) {
    throw new Error(`Command failed (${res.status}): ${cmd} ${args.join(" ")}`);
  }
}

function sha256File(filePath) {
  return createHash("sha256").update(readFileSync(filePath)).digest("hex");
}

rmSync(OUT, { recursive: true, force: true });
rmSync(STAGE, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });
mkdirSync(STAGE, { recursive: true });

// 1. Build zero-flag Node 22 sidecar bundle
run(process.execPath, [join(ROOT, "scripts", "build-sidecar.mjs")], { cwd: ROOT });

// 2. Cross-compile static Go capability egress proxy for all desktop targets
const goDir = join(ROOT, "packages", "egress-proxy");
const goTargets = [
  ["linux", "amd64", ""],
  ["linux", "arm64", ""],
  ["darwin", "arm64", ""],
  ["windows", "amd64", ".exe"],
  ["windows", "arm64", ".exe"],
];
for (const [goos, goarch, ext] of goTargets) {
  const outName = `opencowork-egress-proxy-${goos}-${goarch}${ext}`;
  run(
    "go",
    ["build", "-trimpath", "-ldflags=-s -w", "-o", join(OUT, outName), "./cmd/egress-proxy"],
    {
      cwd: goDir,
      env: { ...process.env, CGO_ENABLED: "0", GOOS: goos, GOARCH: goarch },
    },
  );
}

// 3. Copy locally built Rust broker binary if present
const linuxBroker = join(ROOT, "apps", "desktop", "src-tauri", "target", "release", "opencowork-broker");
if (existsSync(linuxBroker)) {
  const dst = join(OUT, `opencowork-broker-linux-amd64`);
  cpSync(linuxBroker, dst);
  chmodSync(dst, 0o755);
}

// Optional extra CI broker binaries passed via env dir
const extraBrokerDir = process.env.OCW_EXTRA_BROKERS_DIR;

// 4. Standalone sidecar archives
run("tar", ["-czf", join(OUT, `opencowork-sidecar-${VERSION}.tar.gz`), "-C", SIDECAR_DIR, "."]);
run("zip", ["-rq", join(OUT, `opencowork-sidecar-${VERSION}.zip`), "."], { cwd: SIDECAR_DIR });

// 5. Linux portable desktop bundle + .deb package
const linuxLauncher = `#!/usr/bin/env bash
set -euo pipefail
APP_DIR="/opt/opencowork"
if [ ! -d "$APP_DIR" ]; then
  APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
fi
PORT="\${OPENCOWORK_PORT:-4173}"
URL="http://127.0.0.1:\${PORT}"
"$APP_DIR/bin/opencowork-broker" --self-check >/dev/null
(
  sleep 1
  if command -v google-chrome >/dev/null 2>&1; then
    google-chrome --app="$URL" >/dev/null 2>&1 &
  elif command -v chromium >/dev/null 2>&1; then
    chromium --app="$URL" >/dev/null 2>&1 &
  elif command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$URL" >/dev/null 2>&1 &
  fi
) &
exec "$APP_DIR/bin/opencowork-broker" --launch-sidecar "$(command -v node)" "$APP_DIR/sidecar/apps/cli/src/main.mjs" serve --port "$PORT"
`;

const linuxCli = `#!/usr/bin/env bash
set -euo pipefail
APP_DIR="/opt/opencowork"
if [ ! -d "$APP_DIR" ]; then
  APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
fi
exec "$(command -v node)" "$APP_DIR/sidecar/apps/cli/src/main.mjs" "$@"
`;

const linuxStage = join(STAGE, "linux-portable", `opencowork-desktop-${VERSION}-linux-amd64`);
mkdirSync(join(linuxStage, "bin"), { recursive: true });
mkdirSync(join(linuxStage, "sidecar"), { recursive: true });
cpSync(SIDECAR_DIR, join(linuxStage, "sidecar"), { recursive: true });
cpSync(join(OUT, "opencowork-egress-proxy-linux-amd64"), join(linuxStage, "bin", "egress-proxy"));
chmodSync(join(linuxStage, "bin", "egress-proxy"), 0o755);
if (existsSync(join(OUT, "opencowork-broker-linux-amd64"))) {
  cpSync(join(OUT, "opencowork-broker-linux-amd64"), join(linuxStage, "bin", "opencowork-broker"));
  chmodSync(join(linuxStage, "bin", "opencowork-broker"), 0o755);
}
writeFileSync(join(linuxStage, "bin", "opencowork-desktop"), linuxLauncher, "utf8");
writeFileSync(join(linuxStage, "bin", "opencowork"), linuxCli, "utf8");
chmodSync(join(linuxStage, "bin", "opencowork-desktop"), 0o755);
chmodSync(join(linuxStage, "bin", "opencowork"), 0o755);
cpSync(join(ROOT, "assets", "opencowork.svg"), join(linuxStage, "opencowork.svg"));
cpSync(join(ROOT, "LICENSE"), join(linuxStage, "LICENSE"));
cpSync(join(ROOT, "README.md"), join(linuxStage, "README.md"));
run("tar", [
  "-czf",
  join(OUT, `opencowork-desktop-${VERSION}-linux-amd64.tar.gz`),
  "-C",
  join(STAGE, "linux-portable"),
  `opencowork-desktop-${VERSION}-linux-amd64`,
]);

// Build Debian/Ubuntu .deb package if dpkg-deb is available
if (spawnSync("which", ["dpkg-deb"]).status === 0 && existsSync(join(OUT, "opencowork-broker-linux-amd64"))) {
  const debRoot = join(STAGE, "deb");
  mkdirSync(join(debRoot, "DEBIAN"), { recursive: true });
  mkdirSync(join(debRoot, "opt", "opencowork"), { recursive: true });
  mkdirSync(join(debRoot, "usr", "bin"), { recursive: true });
  mkdirSync(join(debRoot, "usr", "share", "applications"), { recursive: true });
  mkdirSync(join(debRoot, "usr", "share", "icons", "hicolor", "scalable", "apps"), { recursive: true });

  cpSync(linuxStage, join(debRoot, "opt", "opencowork"), { recursive: true });
  writeFileSync(
    join(debRoot, "usr", "bin", "opencowork-desktop"),
    '#!/usr/bin/env bash\nexec /opt/opencowork/bin/opencowork-desktop "$@"\n',
    "utf8",
  );
  writeFileSync(
    join(debRoot, "usr", "bin", "opencowork"),
    '#!/usr/bin/env bash\nexec /opt/opencowork/bin/opencowork "$@"\n',
    "utf8",
  );
  writeFileSync(
    join(debRoot, "usr", "bin", "opencowork-broker"),
    '#!/usr/bin/env bash\nexec /opt/opencowork/bin/opencowork-broker "$@"\n',
    "utf8",
  );
  chmodSync(join(debRoot, "usr", "bin", "opencowork-desktop"), 0o755);
  chmodSync(join(debRoot, "usr", "bin", "opencowork"), 0o755);
  chmodSync(join(debRoot, "usr", "bin", "opencowork-broker"), 0o755);

  writeFileSync(
    join(debRoot, "usr", "share", "applications", "opencowork.desktop"),
    `[Desktop Entry]
Name=OpenCowork
Comment=Hardened open-source AI coworker (zero-root-mount sandbox + multi-key router)
Exec=/usr/bin/opencowork-desktop
Icon=opencowork
Terminal=true
Type=Application
Categories=Development;Utility;
StartupNotify=true
`,
    "utf8",
  );
  cpSync(
    join(ROOT, "assets", "opencowork.svg"),
    join(debRoot, "usr", "share", "icons", "hicolor", "scalable", "apps", "opencowork.svg"),
  );
  writeFileSync(
    join(debRoot, "DEBIAN", "control"),
    `Package: opencowork
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Qenovra-ai <support@qenovra.ai>
Recommends: bubblewrap, socat, nodejs
Description: Hardened open-source, model-agnostic, multi-key AI coworker
 Bundles the memory-safe Rust host broker, Go capability egress proxy,
 zero-flag Node 22 sidecar runtime, and Control-Plane Web UI.
`,
    "utf8",
  );
  run("dpkg-deb", [
    "--root-owner-group",
    "--build",
    debRoot,
    join(OUT, `opencowork_${VERSION}_amd64.deb`),
  ]);
}

// 6. Windows portable desktop bundle (.zip)
const winStage = join(STAGE, "win-portable", `opencowork-desktop-${VERSION}-windows-amd64`);
mkdirSync(join(winStage, "bin"), { recursive: true });
mkdirSync(join(winStage, "sidecar"), { recursive: true });
cpSync(SIDECAR_DIR, join(winStage, "sidecar"), { recursive: true });
cpSync(
  join(OUT, "opencowork-egress-proxy-windows-amd64.exe"),
  join(winStage, "bin", "opencowork-egress-proxy.exe"),
);
const winBrokerCandidate = extraBrokerDir
  ? join(extraBrokerDir, "opencowork-broker-windows-2022.exe")
  : "";
if (winBrokerCandidate && existsSync(winBrokerCandidate)) {
  cpSync(winBrokerCandidate, join(winStage, "bin", "opencowork-broker.exe"));
}

writeFileSync(
  join(winStage, "Start-OpenCowork.cmd"),
  `@echo off
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-OpenCowork.ps1"
`,
  "utf8",
);
writeFileSync(
  join(winStage, "Start-OpenCowork.ps1"),
  `$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Port = if ($env:OPENCOWORK_PORT) { $env:OPENCOWORK_PORT } else { "4173" }
$Url = "http://127.0.0.1:$Port"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Host ""
  Write-Host "Node.js >= 22.12 is required to run OpenCowork." -ForegroundColor Yellow
  Write-Host "Install from https://nodejs.org/ and relaunch OpenCowork."
  Read-Host "Press Enter to exit"
  exit 1
}

$Broker = Join-Path $Root "bin\\opencowork-broker.exe"
if (Test-Path $Broker) {
  & $Broker --self-check | Out-Null
}

Start-Job -ScriptBlock {
  param($TargetUrl)
  Start-Sleep -Milliseconds 1200
  $edge = @(
    "$env:ProgramFiles(x86)\\Microsoft\\Edge\\Application\\msedge.exe",
    "$env:ProgramFiles\\Microsoft\\Edge\\Application\\msedge.exe"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  $chrome = @(
    "$env:ProgramFiles\\Google\\Chrome\\Application\\chrome.exe",
    "$env:ProgramFiles(x86)\\Google\\Chrome\\Application\\chrome.exe",
    "$env:LOCALAPPDATA\\Google\\Chrome\\Application\\chrome.exe"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  if ($edge) {
    Start-Process $edge -ArgumentList "--app=$TargetUrl", "--window-size=1360,860"
  } elseif ($chrome) {
    Start-Process $chrome -ArgumentList "--app=$TargetUrl", "--window-size=1360,860"
  } else {
    Start-Process $TargetUrl
  }
} -ArgumentList $Url | Out-Null

$Entry = Join-Path $Root "sidecar\\apps\\cli\\src\\main.mjs"
if (Test-Path $Broker) {
  & $Broker --launch-sidecar (Get-Command node).Source $Entry serve --port $Port
} else {
  & node $Entry serve --port $Port
}
`,
  "utf8",
);
writeFileSync(
  join(winStage, "README-WINDOWS.txt"),
  `OpenCowork v${VERSION} — Windows Portable Desktop Distribution
=============================================================

1. Prerequisites:
   - Node.js >= 22.12 (https://nodejs.org/)
   - Optional for Tier 2 sandbox isolation: WSL2 dedicated distro named "opencowork-sandbox"
     (OpenCowork refuses unsandboxed PowerShell fallback when WSL2 is unavailable.)

2. Launch:
   - Double-click Start-OpenCowork.cmd (or run Start-OpenCowork.ps1 in PowerShell).
   - Opens http://127.0.0.1:4173 and prints your ephemeral Bearer token in the console.

3. Included binaries:
   - bin\\opencowork-egress-proxy.exe  (static Go capability MITM proxy)
   - bin\\opencowork-broker.exe        (when built on Windows CI runner)
   - sidecar\\                         (zero-flag Node 22 runtime + Control-Plane Web UI)

4. Note on signed MSI/NSIS installers:
   - This portable ZIP is unsigned. Native signed .msi/.exe installers require Azure Artifact
     Signing credentials configured on GitHub Actions.
`,
  "utf8",
);
cpSync(join(ROOT, "LICENSE"), join(winStage, "LICENSE"));
run("zip", [
  "-rq",
  join(OUT, `opencowork-desktop-${VERSION}-windows-amd64.zip`),
  `opencowork-desktop-${VERSION}-windows-amd64`,
], { cwd: join(STAGE, "win-portable") });

// 7. macOS arm64 portable desktop bundle (.tar.gz)
const macStage = join(STAGE, "mac-portable", `opencowork-desktop-${VERSION}-darwin-arm64`);
mkdirSync(join(macStage, "bin"), { recursive: true });
mkdirSync(join(macStage, "sidecar"), { recursive: true });
cpSync(SIDECAR_DIR, join(macStage, "sidecar"), { recursive: true });
cpSync(
  join(OUT, "opencowork-egress-proxy-darwin-arm64"),
  join(macStage, "bin", "opencowork-egress-proxy"),
);
chmodSync(join(macStage, "bin", "opencowork-egress-proxy"), 0o755);
const macBrokerCandidate = extraBrokerDir
  ? join(extraBrokerDir, "opencowork-broker-macos-15")
  : "";
if (macBrokerCandidate && existsSync(macBrokerCandidate)) {
  cpSync(macBrokerCandidate, join(macStage, "bin", "opencowork-broker"));
  chmodSync(join(macStage, "bin", "opencowork-broker"), 0o755);
}
writeFileSync(
  join(macStage, "Start-OpenCowork.command"),
  `#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PORT="\${OPENCOWORK_PORT:-4173}"
URL="http://127.0.0.1:\${PORT}"
if [ -x "$ROOT/bin/opencowork-broker" ]; then
  "$ROOT/bin/opencowork-broker" --self-check >/dev/null
fi
(sleep 1; open "$URL" >/dev/null 2>&1 || true) &
if [ -x "$ROOT/bin/opencowork-broker" ]; then
  exec "$ROOT/bin/opencowork-broker" --launch-sidecar "$(command -v node)" "$ROOT/sidecar/apps/cli/src/main.mjs" serve --port "$PORT"
else
  exec "$(command -v node)" "$ROOT/sidecar/apps/cli/src/main.mjs" serve --port "$PORT"
fi
`,
  "utf8",
);
chmodSync(join(macStage, "Start-OpenCowork.command"), 0o755);
cpSync(join(ROOT, "LICENSE"), join(macStage, "LICENSE"));
run("tar", [
  "-czf",
  join(OUT, `opencowork-desktop-${VERSION}-darwin-arm64.tar.gz`),
  "-C",
  join(STAGE, "mac-portable"),
  `opencowork-desktop-${VERSION}-darwin-arm64`,
]);

// 8. Generate SHA256SUMS.txt covering all artifacts in dist/packages/
const files = readdirSync(OUT).sort();
const sums = files.map((f) => `${sha256File(join(OUT, f))}  ${f}`).join("\n") + "\n";
writeFileSync(join(OUT, "SHA256SUMS.txt"), sums, "utf8");

rmSync(STAGE, { recursive: true, force: true });
console.log(`Packaged ${files.length} release artifacts + SHA256SUMS.txt in ${OUT}`);
