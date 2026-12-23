import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { AuditStore } from "../../packages/audit-otlp/src/index.ts";
import { startControlPlaneServer } from "../../apps/cli/src/server.ts";
import { findChromeBinary } from "../../packages/browser-engine/src/index.ts";

test("TEST-API-OFFICE-DIFF-BRW-01: live /api/office/generate, /api/diff & /api/browser/snapshot", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-v100-"));
  const audit = new AuditStore(join(dir, "state.sqlite"));
  const srv = await startControlPlaneServer({
    port: 0,
    audit,
    uiHtmlPath: resolve("apps/web/index.html"),
    allowLoopbackBrowserUnsafe: true,
  });

  const fixtureSrv = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(
      "<!doctype html><html><head><title>GA Browser Check</title></head>" +
        '<body><h1>Ready</h1><button aria-label="Download Brief">DL</button></body></html>',
    );
  });
  await new Promise<void>((r) => fixtureSrv.listen(0, "127.0.0.1", r));
  const fixturePort = (fixtureSrv.address() as AddressInfo).port;

  try {
    const headers = {
      Authorization: `Bearer ${srv.authToken}`,
      "Content-Type": "application/json",
    };

    // 1. UI exposes all v1.0.0 live panels
    const html = await (await fetch(`${srv.url}/`)).text();
    assert.match(html, /Prompt-Injection Risk Classifier/);
    assert.match(html, /Sandboxed Office \/ PDF Generator/);
    assert.match(html, /Ephemeral Chrome Snapshot/);
    assert.match(html, /Unified Diff &amp; Sandboxed HTML Artifact Preview/);

    // 2. /api/diff
    const diffRes = await fetch(`${srv.url}/api/diff`, {
      method: "POST",
      headers,
      body: JSON.stringify({ before: "a\nb", after: "a\nB\nc" }),
    });
    assert.equal(diffRes.status, 200);
    const diff = (await diffRes.json()) as { added: number; removed: number; unified: string };
    assert.equal(diff.added, 2);
    assert.equal(diff.removed, 1);
    assert.match(diff.unified, /\+ B/);

    // 3. /api/office/generate inside bubblewrap returns valid ZIP/DOCX + matching SHA-256
    const offRes = await fetch(`${srv.url}/api/office/generate`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        format: "docx",
        filename: "ga-report.docx",
        title: "OpenCowork 1.0",
        paragraphs: ["Verified inside bubblewrap."],
      }),
    });
    assert.equal(offRes.status, 200);
    const off = (await offRes.json()) as {
      format: string;
      filename: string;
      bytes: number;
      sha256: string;
      base64: string;
    };
    const raw = Buffer.from(off.base64, "base64");
    assert.equal(off.format, "docx");
    assert.equal(off.bytes, raw.byteLength);
    // ZIP magic bytes PK\x03\x04
    assert.equal(raw[0], 0x50);
    assert.equal(raw[1], 0x4b);
    assert.equal(createHash("sha256").update(raw).digest("hex"), off.sha256);

    // 4. /api/browser/snapshot via ephemeral Chrome
    if (findChromeBinary()) {
      const brwRes = await fetch(`${srv.url}/api/browser/snapshot`, {
        method: "POST",
        headers,
        body: JSON.stringify({ url: `http://127.0.0.1:${fixturePort}/` }),
      });
      assert.equal(brwRes.status, 200);
      const snap = (await brwRes.json()) as {
        title: string;
        profileWiped: boolean;
        interactiveElements: Array<{ label: string }>;
      };
      assert.equal(snap.title, "GA Browser Check");
      assert.equal(snap.profileWiped, true);
      assert.ok(snap.interactiveElements.some((el) => el.label === "Download Brief"));
    }
  } finally {
    await srv.close();
    audit.close();
    await new Promise<void>((r) => fixtureSrv.close(() => r()));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("TEST-RELEASE-01: GA governance docs, license & release workflow present", () => {
  for (const rel of [
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
  ]) {
    assert.equal(existsSync(resolve(rel)), true, `Missing ${rel}`);
    const content = readFileSync(resolve(rel), "utf8");
    assert.ok(content.length > 100, `File too short: ${rel}`);
    assert.doesNotMatch(content, /\b(TODO|TBD|FIXME)\b/);
  }
});
