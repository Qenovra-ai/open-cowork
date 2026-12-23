import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { AuditStore } from "../../packages/audit-otlp/src/index.ts";
import { startControlPlaneServer } from "../../apps/cli/src/server.ts";
import { validateBrowserTargetUrl } from "../../packages/browser-engine/src/index.ts";
import { CredentialVault } from "../../packages/credential-vault/src/index.ts";
import {
  assertAuthorizedSpawnRPC,
  BubblewrapDriver,
  validateHostMountPath,
} from "../../packages/sandbox-drivers/src/index.ts";
import { generateOfficeDeliverable, type OfficeFormat } from "../../packages/agent-core/src/office.ts";
import { WebhookGate } from "../../packages/trigger-bus/src/index.ts";

test("SEC-01: Control plane Web UI escapes dynamic HTML and removes inline onclick", () => {
  const html = readFileSync(resolve("apps/web/index.html"), "utf8");
  assert.match(html, /const esc = \(v\)/);
  assert.doesNotMatch(html, /onclick="purgeSession/);
  assert.match(html, /data-purge-id="\$\{esc\(s\.id\)\}"/);
  assert.match(html, /\$\{esc\(c\.name\)\}/);
  assert.match(html, /\$\{esc\(f\.message\)\}/);
});

test("SEC-02: Browser SSRF guard blocks metadata, RFC1918, loopback by default", async () => {
  for (const blocked of [
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://127.0.0.1:8080/",
    "http://localhost:3000/",
    "http://10.0.0.1/",
    "http://172.16.5.4/",
    "http://192.168.1.1/",
    "http://[::1]:8080/",
    "http://[::ffff:169.254.169.254]/",
    "file:///etc/passwd",
    "http://user:pass@93.184.216.34/",
  ]) {
    await assert.rejects(() => validateBrowserTargetUrl(blocked), /ERR_BROWSER_/);
  }
  const allowedIp = await validateBrowserTargetUrl("https://93.184.216.34/");
  assert.equal(allowedIp.hostname, "93.184.216.34");
  const allowedLoopback = await validateBrowserTargetUrl("http://127.0.0.1:12345/", {
    allowLoopbackUnsafe: true,
  });
  assert.equal(allowedLoopback.port, "12345");
});

test("SEC-04 & SEC-08: Subtree mount guard & case-insensitive RPC override rejection", () => {
  assert.throws(() => validateHostMountPath("/etc/ssl"), /ERR_MOUNT_FORBIDDEN/);
  assert.throws(() => validateHostMountPath("/usr/bin"), /ERR_MOUNT_FORBIDDEN/);
  assert.throws(() => validateHostMountPath("/tmp\0evil"), /ERR_MOUNT_INVALID/);
  const homeSsh = join(homedir(), ".ssh");
  if (existsSync(homeSsh)) {
    assert.throws(() => validateHostMountPath(homeSsh), /ERR_MOUNT_FORBIDDEN/);
  }

  for (const badPayload of [
    { command: "id", ISRESUME: true },
    { command: "id", AllowedDomains: ["*"] },
    { command: "id", " UID ": 0 },
    { command: "id", MoUnTs: ["/"] },
  ]) {
    assert.throws(() => assertAuthorizedSpawnRPC(badPayload), /ERR_RPC_PARAM_FORBIDDEN/);
  }
});

test("SEC-05: Office generator rejects injected format and mismatched extension", async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "ocw-sec05-"));
  const wsDir = join(tmpDir, "workspace");
  mkdirSync(wsDir, { recursive: true });
  try {
    const driver = new BubblewrapDriver();
    const sbx = driver.createSession("sec05", [{ label: "ws", hostPath: wsDir, mode: "rw" }]);
    await assert.rejects(
      () =>
        generateOfficeDeliverable(driver, sbx, sbx.mounts[0]!, {
          format: 'docx"]; import os; os.system("id"); #' as OfficeFormat,
          filename: "evil.docx",
        }),
      /ERR_OFFICE_FORMAT_INVALID/,
    );
    await assert.rejects(
      () =>
        generateOfficeDeliverable(driver, sbx, sbx.mounts[0]!, {
          format: "docx",
          filename: "/etc/passwd",
        }),
      /ERR_OFFICE_FILENAME_INVALID/,
    );
    await assert.rejects(
      () =>
        generateOfficeDeliverable(driver, sbx, sbx.mounts[0]!, {
          format: "docx",
          filename: "mismatch.pdf",
        }),
      /ERR_OFFICE_FILENAME_INVALID/,
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SEC-06 & SEC-02 API: Host header check, malformed JSON 400, oversized 413, SSRF 403", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-sec06-"));
  const audit = new AuditStore(join(dir, "state.sqlite"));
  const srv = await startControlPlaneServer({
    port: 0,
    audit,
    uiHtmlPath: resolve("apps/web/index.html"),
  });
  try {
    const headers = {
      Authorization: `Bearer ${srv.authToken}`,
      "Content-Type": "application/json",
    };

    // 1. DNS rebinding Host header rejected with 403
    const rebindRes = await new Promise<number>((resolveStatus, reject) => {
      import("node:http").then(({ request }) => {
        const req = request(
          {
            hostname: "127.0.0.1",
            port: srv.port,
            path: "/api/health",
            method: "GET",
            headers: { ...headers, Host: "evil.rebind.example:80" },
          },
          (res) => {
            res.resume();
            resolveStatus(res.statusCode ?? 0);
          },
        );
        req.on("error", reject);
        req.end();
      });
    });
    assert.equal(rebindRes, 403);

    // 2. Malformed JSON returns 400 (not 500)
    const badJson = await fetch(`${srv.url}/api/pi/assess`, {
      method: "POST",
      headers,
      body: "{not-json",
    });
    assert.equal(badJson.status, 400);

    // 3. Oversized body returns 413
    const bigRes = await fetch(`${srv.url}/api/pi/assess`, {
      method: "POST",
      headers,
      body: JSON.stringify({ text: "x".repeat(300 * 1024) }),
    });
    assert.equal(bigRes.status, 413);

    // 4. Malformed URL encoding in DELETE session returns 400
    const badEnc = await fetch(`${srv.url}/api/sessions/%E0%A4%A`, {
      method: "DELETE",
      headers,
    });
    assert.equal(badEnc.status, 400);

    // 5. SSRF metadata target rejected with 403 by default
    const ssrfRes = await fetch(`${srv.url}/api/browser/snapshot`, {
      method: "POST",
      headers,
      body: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }),
    });
    assert.equal(ssrfRes.status, 403);
  } finally {
    await srv.close();
    audit.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SEC-09 & SEC-10: Atomic vault save/wrong-passphrase error & WebhookGate bounds", () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-sec09-"));
  const vaultPath = join(dir, "vault.enc");
  try {
    const v1 = new CredentialVault({ vaultPath, passphrase: "correct-horse-battery" });
    v1.set("llm.anthropic", "sk-ant-test-secret-0123456789");
    v1.save();
    assert.equal(v1.resolve("secret_ref://vault/llm.anthropic"), "sk-ant-test-secret-0123456789");

    assert.throws(
      () => new CredentialVault({ vaultPath, passphrase: "wrong-passphrase" }),
      /ERR_VAULT_DECRYPT/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const gate = new WebhookGate(60_000, 2, 1024);
  const nowSec = Math.floor(Date.now() / 1000);
  const sign = (body: string) =>
    "sha256=" + createHmac("sha256", "sec").update(`${nowSec}.${body}`).digest("hex");

  // Body exceeding maxBodyBytes rejected
  const huge = "a".repeat(2048);
  assert.throws(
    () =>
      gate.verify({
        rawBody: huge,
        timestampHeader: String(nowSec),
        signatureHeader: sign(huge),
        idempotencyKey: "k-huge",
        secret: "sec",
      }),
    /ERR_WEBHOOK_BODY_TOO_LARGE/,
  );

  // Dedup cap evicts oldest cleanly
  for (const key of ["k1", "k2", "k3"]) {
    const body = `{"event":"${key}"}`;
    assert.equal(
      gate.verify({
        rawBody: body,
        timestampHeader: String(nowSec),
        signatureHeader: sign(body),
        idempotencyKey: key,
        secret: "sec",
      }).accepted,
      true,
    );
  }
  const body1 = '{"event":"k1"}';
  assert.equal(
    gate.verify({
      rawBody: body1,
      timestampHeader: String(nowSec),
      signatureHeader: sign(body1),
      idempotencyKey: "k1",
      secret: "sec",
    }).accepted,
    true,
  );
});
