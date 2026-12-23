import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  detectCaptchaChallenge,
  findChromeBinary,
  isCookieImportAllowed,
  snapshotUrlEphemeral,
} from "../../packages/browser-engine/src/index.ts";
import { generateOfficeDeliverable } from "../../packages/agent-core/src/office.ts";
import {
  BubblewrapDriver,
  DockerDriver,
  buildDarwinVZProfile,
  buildFirecrackerConfig,
  buildWindowsHCSProfile,
} from "../../packages/sandbox-drivers/src/index.ts";

test("TEST-BRW-01: cookie denylist, CAPTCHA handoff & live ephemeral headless Chrome snapshot", async () => {
  // Banking, email, SSO MUST be blocked by default.
  assert.equal(isCookieImportAllowed("chase.com").allowed, false);
  assert.equal(isCookieImportAllowed("mail.google.com").allowed, false);
  assert.equal(isCookieImportAllowed("login.microsoftonline.com").allowed, false);
  assert.equal(isCookieImportAllowed("sub.okta.com").allowed, false);
  assert.equal(isCookieImportAllowed("docs.example.org").allowed, true);
  assert.equal(
    isCookieImportAllowed("docs.example.org", { disabledByPolicy: true }).allowed,
    false,
  );
  // Explicit allowlist override permitted when not org-disabled.
  assert.equal(
    isCookieImportAllowed("github.com", { explicitAllowlist: ["github.com"] }).allowed,
    true,
  );

  // CAPTCHA detector pauses for human handoff (never attempts bypass).
  assert.equal(detectCaptchaChallenge("<div>Please verify you are human</div>").detected, true);
  assert.equal(detectCaptchaChallenge('<div class="cf-turnstile"></div>').detected, true);
  assert.equal(detectCaptchaChallenge("<h1>Normal docs page</h1>").detected, false);

  // Live ephemeral Chrome test (runs only when Chrome/Chromium is present).
  const chrome = findChromeBinary();
  if (!chrome) return;

  const srv = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(
      "<!doctype html><html><head><title>OpenCowork Local Fixture</title></head>" +
        '<body><h1>Hello Browser</h1><button aria-label="Approve Task">OK</button>' +
        '<a href="/report">Open Report</a></body></html>',
    );
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as AddressInfo).port;
  try {
    const snap = await snapshotUrlEphemeral(`http://127.0.0.1:${port}/`, {
      chromeBin: chrome,
      allowLoopbackUnsafe: true,
    });
    assert.equal(snap.title, "OpenCowork Local Fixture");
    assert.match(snap.textExcerpt, /Hello Browser/);
    assert.ok(snap.interactiveElements.some((el) => el.label === "Approve Task"));
    assert.equal(snap.requiresHumanHandoff, false);
    assert.equal(snap.profileWiped, true);
    assert.equal(existsSync(snap.profileDir), false);
  } finally {
    await new Promise<void>((r) => srv.close(() => r()));
  }
});

test("TEST-OFF-01: sandboxed DOCX, XLSX, PPTX & PDF generation inside bubblewrap", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-office-"));
  const ws = join(dir, "workspace");
  mkdirSync(ws, { recursive: true });
  try {
    const driver = new BubblewrapDriver();
    const session = driver.createSession("off01", [{ label: "ws", hostPath: ws, mode: "rw" }]);
    const mount = session.mounts[0]!;

    const docx = await generateOfficeDeliverable(driver, session, mount, {
      format: "docx",
      filename: "report.docx",
      title: "Q4 Summary",
      paragraphs: ["Revenue rose 22%.", "Zero critical CVEs."],
    });
    const xlsx = await generateOfficeDeliverable(driver, session, mount, {
      format: "xlsx",
      filename: "metrics.xlsx",
      sheetName: "KPIs",
      rows: [["Metric", "Value"], ["LatencyMs", 42], ["PassRate", 100]],
    });
    const pptx = await generateOfficeDeliverable(driver, session, mount, {
      format: "pptx",
      filename: "deck.pptx",
      slides: [{ title: "OpenCowork v1.0", bullets: ["Zero root mount", "Multi-key router"] }],
    });
    const pdf = await generateOfficeDeliverable(driver, session, mount, {
      format: "pdf",
      filename: "brief.pdf",
      title: "Executive Brief",
      paragraphs: ["All 26 red-team & parity checks passed."],
    });

    assert.ok(docx.bytes > 200);
    assert.ok(xlsx.bytes > 200);
    assert.ok(pptx.bytes > 200);
    assert.ok(pdf.bytes > 200);

    // Validate real OOXML ZIP archives and XML well-formedness via Python stdlib.
    const verify = spawnSync(
      "python3",
      [
        "-c",
        `
import zipfile, xml.etree.ElementTree as ET, sys
checks = [
  ("${docx.hostPath}", "word/document.xml"),
  ("${xlsx.hostPath}", "xl/worksheets/sheet1.xml"),
  ("${pptx.hostPath}", "ppt/slides/slide1.xml"),
]
for path, member in checks:
  with zipfile.ZipFile(path) as zf:
    assert zf.testzip() is None, f"corrupt zip {path}"
    data = zf.read(member)
    ET.fromstring(data)
print("OOXML_OK")
`,
      ],
      { encoding: "utf8" },
    );
    assert.equal(verify.status, 0, verify.stderr);
    assert.match(verify.stdout, /OOXML_OK/);

    const pdfBytes = readFileSync(pdf.hostPath, "latin1");
    assert.ok(pdfBytes.startsWith("%PDF-1.4\n"));
    assert.ok(pdfBytes.includes("xref"));
    assert.ok(pdfBytes.trimEnd().endsWith("%%EOF"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("TEST-DKR-01 & TEST-VMM-01: hardened DockerDriver args & Tier 2 MicroVM configs", () => {
  const dir = mkdtempSync(join(tmpdir(), "ocw-vmm-"));
  const ws = join(dir, "workspace");
  mkdirSync(ws, { recursive: true });
  try {
    const dkr = new DockerDriver("alpine:3.20");
    const sess = dkr.createSession("dkr01", [{ label: "ws", hostPath: ws, mode: "ro" }]);
    const args = dkr.buildArgs(sess, { command: "echo", args: ["ok"] });
    assert.ok(args.includes("--network=none"));
    assert.ok(args.includes("--read-only"));
    assert.ok(args.includes("--cap-drop=ALL"));
    assert.ok(args.includes("--security-opt=no-new-privileges:true"));
    assert.ok(args.includes("--user=65534:65534"));

    // Firecracker / Darwin VZ / Windows HCS configs reject root & $HOME mounts.
    assert.throws(
      () =>
        buildFirecrackerConfig({
          kernelImagePath: "/vmlinux",
          rootfsPath: "/rootfs.ext4",
          scratchDiskPath: "/scratch.ext4",
          vsockUdsPath: "/tmp/v.sock",
          mounts: [{ label: "bad", hostPath: "/", mode: "ro" }],
        }),
      /ERR_MOUNT_FORBIDDEN/,
    );
    assert.throws(
      () => buildDarwinVZProfile({ mounts: [{ label: "bad", hostPath: homedir(), mode: "ro" }] }),
      /ERR_MOUNT_FORBIDDEN/,
    );

    const fc = buildFirecrackerConfig({
      kernelImagePath: "/vmlinux",
      rootfsPath: "/rootfs.ext4",
      scratchDiskPath: "/scratch.ext4",
      vsockUdsPath: "/tmp/v.sock",
      mounts: [{ label: "ws", hostPath: ws, mode: "rw-no-delete" }],
    });
    assert.deepEqual(fc["network-interfaces"], []);
    const bootArgs = (fc["boot-source"] as { boot_args: string }).boot_args;
    assert.match(bootArgs, /module\.sig_enforce=1/);
    assert.match(bootArgs, /unprivileged_userns_clone=0/);

    const vz = buildDarwinVZProfile({ mounts: [{ label: "ws", hostPath: ws, mode: "ro" }] });
    assert.equal(vz.allowFullHostRootMount, false);
    assert.deepEqual(vz.networkDevices, []);

    const hcs = buildWindowsHCSProfile({ mounts: [{ label: "ws", hostPath: ws, mode: "rw-no-delete" }] });
    assert.equal(hcs.enableOutboundNat, false);
    assert.equal(hcs.enforceServerSideRpcAuthz, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
