import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { discoverSkills } from "../../packages/agent-core/src/index.ts";
import { hashToolSchemas, type MCPToolSchema } from "../../packages/mcp-broker/src/index.ts";
import { scanPluginDirectory } from "../../packages/plugin-sdk/src/index.ts";

const CLI_ARGS = [
  "--experimental-strip-types",
  "--no-warnings=ExperimentalWarning",
  resolve("apps/cli/src/main.ts"),
];

test("TEST-PLUG-01: bundled weekly-brief plugin passes scanner, skill loader & MCP hash", () => {
  const pluginDir = resolve("plugins/weekly-brief");
  const scan = scanPluginDirectory(pluginDir);
  assert.equal(scan.passed, true);
  assert.equal(scan.findings.length, 0);
  assert.equal(scan.manifest.name, "weekly-brief");
  assert.equal(scan.skills.length, 1);

  const skills = discoverSkills(join(pluginDir, "skills"));
  assert.equal(skills.length, 1);
  assert.equal(skills[0]?.name, "weekly-brief");

  const tools = JSON.parse(
    readFileSync(join(pluginDir, "tools.json"), "utf8"),
  ) as MCPToolSchema[];
  const digest = hashToolSchemas(tools);
  assert.match(digest, /^[0-9a-f]{64}$/);
});

test("TEST-INIT-01 & TEST-CLI-01: opencowork init, plugin scan & mcp hash CLI flows", () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-init-"));
  try {
    const initRes = spawnSync(process.execPath, [...CLI_ARGS, "init", "--dir", dir], {
      encoding: "utf8",
    });
    assert.equal(initRes.status, 0, initRes.stderr);

    const poolsFile = join(dir, "pools.example.json");
    const policyFile = join(dir, "policy.example.json");
    assert.equal(existsSync(poolsFile), true);
    assert.equal(existsSync(policyFile), true);
    assert.equal(statSync(poolsFile).mode & 0o777, 0o600);
    assert.equal(statSync(policyFile).mode & 0o777, 0o600);

    // Ensure starter config uses secret_ref:// pointers only (no plaintext keys).
    const poolsText = readFileSync(poolsFile, "utf8");
    assert.match(poolsText, /secret_ref:\/\/env\//);
    assert.doesNotMatch(poolsText, /sk-ant-|sk-proj-/);
    JSON.parse(poolsText);
    JSON.parse(readFileSync(policyFile, "utf8"));

    // Verify CLI plugin scan & mcp hash exit 0.
    const scanRes = spawnSync(
      process.execPath,
      [...CLI_ARGS, "plugin", "scan", resolve("plugins/weekly-brief")],
      { encoding: "utf8" },
    );
    assert.equal(scanRes.status, 0, scanRes.stderr);
    assert.equal((JSON.parse(scanRes.stdout) as { passed: boolean }).passed, true);

    const hashRes = spawnSync(
      process.execPath,
      [...CLI_ARGS, "mcp", "hash", resolve("plugins/weekly-brief/tools.json")],
      { encoding: "utf8" },
    );
    assert.equal(hashRes.status, 0, hashRes.stderr);
    assert.match(hashRes.stdout.trim(), /^[0-9a-f]{64}$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
