import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  validateWindowsMountPath,
  windowsPathToWslPath,
  WindowsWSL2Driver,
} from "../../packages/sandbox-drivers/src/index.ts";

test("WIN-01: Windows NTFS path guard blocks UNC, device paths, ADS, DOS names, roots & creds", () => {
  const opts = { userProfile: "C:\\Users\\alice" };
  for (const bad of [
    "",
    "relative\\path",
    "\\\\server\\share\\docs",
    "//server/share/docs",
    "\\\\?\\C:\\workspace",
    "\\\\.\\PhysicalDrive0",
    "C:\\",
    "c:/",
    "C:\\Windows",
    "C:\\Windows\\System32",
    "C:\\Program Files\\App",
    "C:\\Program Files (x86)\\App",
    "C:\\ProgramData\\Secrets",
    "C:\\Users\\alice",
    "C:\\Users\\alice\\.ssh",
    "C:\\Users\\alice\\.aws\\credentials",
    "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Credentials",
    "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Credentials",
    "C:\\work\\file.txt:hidden",
    "C:\\work\\CON",
    "C:\\work\\NUL.txt",
    "C:\\work\\COM1",
    "C:\\work\\trail.",
    "C:\\work\\space ",
    "C:\\work\\..\\Windows",
    "C:\\work\0evil",
  ]) {
    assert.throws(() => validateWindowsMountPath(bad, opts), /ERR_WIN_MOUNT_/);
  }

  const ok = validateWindowsMountPath("c:/Users/alice/projects/brief/", opts);
  assert.equal(ok, "C:\\Users\\alice\\projects\\brief");
  assert.equal(windowsPathToWslPath(ok), "/mnt/c/Users/alice/projects/brief");
});

test("WIN-02: WindowsWSL2Driver fails closed on non-Windows & builds scoped bwrap args without /mnt/c root", () => {
  const driver = new WindowsWSL2Driver({ userProfile: "C:\\Users\\alice" });
  if (process.platform !== "win32") {
    assert.equal(driver.healthCheck().ok, false);
    assert.throws(
      () =>
        driver.createSession("win01", [
          { label: "ws", hostPath: "C:\\Users\\alice\\projects\\brief", mode: "ro" },
        ]),
      /ERR_WIN_SANDBOX_UNAVAILABLE/,
    );
  }

  const session = driver.buildSessionSpec(
    "win01",
    [{ label: "ws", hostPath: "C:\\Users\\alice\\projects\\brief", mode: "ro" }],
    { proxyUrl: "http://127.0.0.1:3128" },
  );
  const args = driver.buildArgs(session, { command: "/bin/ls", args: ["-la"] });
  assert.deepEqual(args.slice(0, 6), ["-d", "opencowork-sandbox", "--exec", "bwrap", "--unshare-all", "--die-with-parent"]);
  assert.ok(args.includes("/mnt/c/Users/alice/projects/brief"));
  // Never bind-mount drive root /mnt/c directly
  assert.equal(args.includes("/mnt/c"), false);
  assert.equal(args.includes("--ro-bind"), true);
});

test("WIN-03: Zero-flag Node 22 sidecar bundle runs plain `node` without --experimental-strip-types", () => {
  const buildRes = spawnSync(process.execPath, [resolve("scripts/build-sidecar.mjs")], {
    encoding: "utf8",
  });
  assert.equal(buildRes.status, 0, buildRes.stderr);

  const entry = resolve("dist/sidecar/apps/cli/src/main.mjs");
  assert.equal(existsSync(entry), true);
  assert.equal(existsSync(resolve("dist/sidecar/apps/web/index.html")), true);
  assert.equal(existsSync(resolve("dist/sidecar/packages/agent-core/src/office_gen.py")), true);

  // Execute with plain Node (NO --experimental-strip-types flag!)
  const runRes = spawnSync(process.execPath, [entry, "plugin", "scan", "plugins/weekly-brief"], {
    encoding: "utf8",
  });
  assert.equal(runRes.status, 0, runRes.stderr);
  const parsed = JSON.parse(runRes.stdout) as { passed: boolean };
  assert.equal(parsed.passed, true);
});
