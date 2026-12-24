import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { lookup as dnsLookup } from "node:dns/promises";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, isIP, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Isolated Ephemeral Browser Engine (OCW-021 / THREAT-10 / ADR-006).
 *
 * Security invariants:
 *   1. ALWAYS launches with a fresh temporary `--user-data-dir` wiped on close
 *      (never attaches to the user's real Chrome profile/cookies).
 *   2. Default-deny cookie import guard blocks banking, email, and SSO domains.
 *   3. Detects CAPTCHA / bot-check challenges and returns `requiresHumanHandoff: true`
 *      — never attempts to solve or bypass anti-bot gates.
 *   4. Uses Node 22 built-in `WebSocket` for zero-dependency CDP control.
 */
export const DEFAULT_DENIED_COOKIE_DOMAINS: readonly string[] = [
  "accounts.google.com",
  "mail.google.com",
  "login.microsoftonline.com",
  "outlook.office.com",
  "outlook.live.com",
  "okta.com",
  "auth0.com",
  "duosecurity.com",
  "chase.com",
  "bankofamerica.com",
  "wellsfargo.com",
  "citibank.com",
  "paypal.com",
  "stripe.com",
  "github.com",
  "aws.amazon.com",
  "console.cloud.google.com",
  "portal.azure.com",
];

export function isCookieImportAllowed(
  domain: string,
  options: { explicitAllowlist?: readonly string[]; disabledByPolicy?: boolean } = {},
): { allowed: boolean; reason: string } {
  if (options.disabledByPolicy) {
    return { allowed: false, reason: "Cookie import is disabled by organization policy." };
  }
  const normalized = domain.toLowerCase().trim().replace(/^\./, "");
  if (!normalized || !/^[a-z0-9.-]+$/.test(normalized)) {
    return { allowed: false, reason: `Invalid cookie domain "${domain}".` };
  }
  for (const denied of DEFAULT_DENIED_COOKIE_DOMAINS) {
    if (normalized === denied || normalized.endsWith(`.${denied}`)) {
      if (options.explicitAllowlist?.includes(normalized)) {
        return { allowed: true, reason: `Explicitly allowlisted by user override (${normalized}).` };
      }
      return {
        allowed: false,
        reason: `Domain "${normalized}" is in high-risk banking/email/SSO denylist (THREAT-10).`,
      };
    }
  }
  return { allowed: true, reason: "Domain permitted for opt-in cookie import." };
}

export interface BrowserSnapshot {
  readonly url: string;
  readonly title: string;
  readonly textExcerpt: string;
  readonly interactiveElements: ReadonlyArray<{ tag: string; role: string; label: string; href?: string }>;
  readonly requiresHumanHandoff: boolean;
  readonly handoffReason?: string;
  readonly profileDir: string;
  readonly profileWiped: boolean;
}

const CAPTCHA_RE = /(recaptcha|hcaptcha|cf-turnstile|verify you are human|captcha-delivery|i am not a robot)/i;

export function detectCaptchaChallenge(htmlOrText: string): {
  detected: boolean;
  reason?: string;
} {
  const m = CAPTCHA_RE.exec(htmlOrText);
  if (!m) return { detected: false };
  return {
    detected: true,
    reason: `Detected human-verification challenge ("${m[0]}"). Pausing for manual user handoff.`,
  };
}

export function findChromeBinary(): string | undefined {
  for (const bin of ["google-chrome", "chromium", "chromium-browser"]) {
    const res = spawnSync("which", [bin], { encoding: "utf8" });
    if (res.status === 0 && res.stdout.trim()) {
      return res.stdout.trim();
    }
  }
  return undefined;
}

async function freePort(): Promise<number> {
  const srv = createServer();
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const p = (srv.address() as AddressInfo).port;
  await new Promise<void>((r) => srv.close(() => r()));
  return p;
}

export interface SnapshotOptions {
  readonly proxyUrl?: string;
  readonly timeoutMs?: number;
  readonly maxTextChars?: number;
  readonly chromeBin?: string;
  readonly allowLoopbackUnsafe?: boolean;
}

function isBlockedIPv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function isBlockedIp(rawIp: string, allowLoopbackUnsafe = false): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  // Unmap decimal IPv4-mapped IPv6 (::ffff:169.254.169.254)
  const v4MappedDec = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
  if (v4MappedDec && v4MappedDec[1]) {
    if (allowLoopbackUnsafe && v4MappedDec[1].startsWith("127.")) return false;
    return isBlockedIPv4(v4MappedDec[1]);
  }
  // Unmap hex-normalized IPv4-mapped IPv6 (WHATWG URL produces ::ffff:a9fe:a9fe)
  const v4MappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(ip);
  if (v4MappedHex && v4MappedHex[1] && v4MappedHex[2]) {
    const hi = parseInt(v4MappedHex[1], 16);
    const lo = parseInt(v4MappedHex[2], 16);
    const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    if (allowLoopbackUnsafe && dotted.startsWith("127.")) return false;
    return isBlockedIPv4(dotted);
  }
  if (ip === "::1") return !allowLoopbackUnsafe;
  if (
    ip === "::" ||
    ip.startsWith("fc") ||
    ip.startsWith("fd") ||
    ip.startsWith("fe80:") ||
    ip.startsWith("fe9") ||
    ip.startsWith("fea") ||
    ip.startsWith("feb")
  ) {
    return true;
  }
  if (isIP(ip) === 4) {
    if (allowLoopbackUnsafe && ip.startsWith("127.")) return false;
    return isBlockedIPv4(ip);
  }
  return false;
}

/**
 * Blocks SSRF targets (cloud metadata 169.254.169.254, RFC1918 private networks,
 * link-local, loopback by default) before launching headless Chrome (SEC-02).
 */
export async function validateBrowserTargetUrl(
  targetUrl: string,
  options: { allowLoopbackUnsafe?: boolean } = {},
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error(`ERR_BROWSER_URL_INVALID: malformed URL "${targetUrl}".`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`ERR_BROWSER_PROTOCOL: unsupported scheme "${parsed.protocol}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("ERR_BROWSER_URL_INVALID: embedded credentials in URL are forbidden.");
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!hostname) {
    throw new Error("ERR_BROWSER_URL_INVALID: missing hostname.");
  }
  if (hostname === "metadata.google.internal") {
    throw new Error("ERR_BROWSER_SSRF_BLOCKED: cloud metadata host is forbidden.");
  }
  if (hostname === "localhost" || hostname.endsWith(".localhost")) {
    if (!options.allowLoopbackUnsafe) {
      throw new Error(`ERR_BROWSER_SSRF_BLOCKED: loopback host "${hostname}" is forbidden.`);
    }
    return parsed;
  }
  if (isIP(hostname)) {
    if (isBlockedIp(hostname, options.allowLoopbackUnsafe)) {
      throw new Error(`ERR_BROWSER_SSRF_BLOCKED: target IP "${hostname}" falls in a blocked range.`);
    }
    return parsed;
  }
  const records = await dnsLookup(hostname, { all: true, verbatim: true });
  if (records.length === 0) {
    throw new Error(`ERR_BROWSER_SSRF_BLOCKED: DNS lookup returned no addresses for "${hostname}".`);
  }
  for (const rec of records) {
    if (isBlockedIp(rec.address, options.allowLoopbackUnsafe)) {
      throw new Error(
        `ERR_BROWSER_SSRF_BLOCKED: "${hostname}" resolved to blocked address "${rec.address}".`,
      );
    }
  }
  return parsed;
}

export async function snapshotUrlEphemeral(
  targetUrl: string,
  opts: SnapshotOptions = {},
): Promise<BrowserSnapshot> {
  const parsed = await validateBrowserTargetUrl(targetUrl, {
    allowLoopbackUnsafe: Boolean(opts.allowLoopbackUnsafe),
  });
  const chromeBin = opts.chromeBin ?? findChromeBinary();
  if (!chromeBin) {
    throw new Error("ERR_BROWSER_MISSING: no Chromium/Chrome binary found on PATH.");
  }

  const profileDir = mkdtempSync(join(tmpdir(), "ocw-chrome-"));
  const debugPort = await freePort();
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const maxTextChars = opts.maxTextChars ?? 4000;

  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-sync",
    "--no-first-run",
    "--no-default-browser-check",
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${debugPort}`,
    "--remote-debugging-address=127.0.0.1",
    ...(opts.proxyUrl ? [`--proxy-server=${opts.proxyUrl}`] : []),
    "about:blank",
  ];

  const proc: ChildProcess = spawn(chromeBin, args, {
    stdio: ["ignore", "ignore", "pipe"],
    detached: process.platform !== "win32",
  });

  let ws: WebSocket | undefined;
  let profileWiped = false;

  try {
    // Wait for DevTools HTTP endpoint
    const deadline = Date.now() + timeoutMs;
    let targetWsUrl: string | undefined;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`http://127.0.0.1:${debugPort}/json/new?${encodeURIComponent(parsed.toString())}`, {
          method: "PUT",
        });
        if (res.ok) {
          const info = (await res.json()) as { webSocketDebuggerUrl?: string };
          if (info.webSocketDebuggerUrl) {
            targetWsUrl = info.webSocketDebuggerUrl;
            break;
          }
        }
      } catch {
        // Still booting
      }
      await new Promise((r) => setTimeout(r, 100));
    }

    if (!targetWsUrl) {
      throw new Error("ERR_BROWSER_BOOT: DevTools endpoint did not become ready in time.");
    }

    ws = new WebSocket(targetWsUrl);
    await new Promise<void>((res, rej) => {
      const t = setTimeout(() => rej(new Error("ERR_CDP_CONNECT_TIMEOUT")), 5000);
      ws!.addEventListener("open", () => {
        clearTimeout(t);
        res();
      });
      ws!.addEventListener("error", (e) => {
        clearTimeout(t);
        rej(e);
      });
    });

    let msgId = 0;
    const send = (method: string, params: Record<string, unknown> = {}) =>
      new Promise<Record<string, unknown>>((resolveCmd, rejectCmd) => {
        const id = ++msgId;
        const timer = setTimeout(() => rejectCmd(new Error(`CDP timeout: ${method}`)), 8000);
        const onMsg = (ev: MessageEvent) => {
          const data = JSON.parse(String(ev.data)) as { id?: number; result?: Record<string, unknown>; error?: { message: string } };
          if (data.id !== id) return;
          ws!.removeEventListener("message", onMsg);
          clearTimeout(timer);
          if (data.error) rejectCmd(new Error(data.error.message));
          else resolveCmd(data.result ?? {});
        };
        ws!.addEventListener("message", onMsg);
        ws!.send(JSON.stringify({ id, method, params }));
      });

    await send("Page.enable");
    await send("Runtime.enable");
    await send("Page.navigate", { url: parsed.toString() });

    // Wait briefly for DOMContentLoaded/load stabilization
    await new Promise((r) => setTimeout(r, 500));

    const expr = `(() => {
      const title = document.title || "";
      const finalUrl = String(window.location && window.location.href || "");
      const bodyText = (document.body ? document.body.innerText : "").slice(0, ${maxTextChars});
      const els = [...document.querySelectorAll("a,button,input,select,textarea,[role]")]
        .slice(0, 40)
        .map(el => ({
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute("role") || el.tagName.toLowerCase(),
          label: (el.getAttribute("aria-label") || el.innerText || el.getAttribute("placeholder") || el.getAttribute("name") || "").trim().slice(0, 80),
          href: el.tagName.toLowerCase() === "a" ? (el.getAttribute("href") || "") : undefined
        }));
      return JSON.stringify({ finalUrl, title, bodyText, els, htmlHead: document.documentElement ? document.documentElement.outerHTML.slice(0, 8000) : "" });
    })()`;

    const evalRes = await send("Runtime.evaluate", { expression: expr, returnByValue: true });
    const rawVal = (evalRes.result as { value?: string } | undefined)?.value;
    if (!rawVal) {
      throw new Error("ERR_BROWSER_EVAL: empty page evaluation result.");
    }
    const page = JSON.parse(rawVal) as {
      finalUrl?: string;
      title: string;
      bodyText: string;
      els: Array<{ tag: string; role: string; label: string; href?: string }>;
      htmlHead: string;
    };

    // Re-validate final landed URL to defend against redirect-based SSRF (302 -> metadata).
    if (page.finalUrl && page.finalUrl !== "about:blank") {
      await validateBrowserTargetUrl(page.finalUrl, {
        allowLoopbackUnsafe: Boolean(opts.allowLoopbackUnsafe),
      });
    }

    const captcha = detectCaptchaChallenge(`${page.title}\n${page.bodyText}\n${page.htmlHead}`);

    ws.close();
    ws = undefined;
    await terminateProcessTree(proc);
    profileWiped = await wipeProfileDir(profileDir);

    return {
      url: parsed.toString(),
      title: page.title,
      textExcerpt: page.bodyText,
      interactiveElements: page.els,
      requiresHumanHandoff: captcha.detected,
      ...(captcha.reason ? { handoffReason: captcha.reason } : {}),
      profileDir,
      profileWiped,
    };
  } catch (err) {
    if (ws) ws.close();
    await terminateProcessTree(proc);
    try {
      await wipeProfileDir(profileDir);
    } catch {
      // Do not mask primary snapshot error during cleanup.
    }
    throw err;
  }
}

async function terminateProcessTree(proc: ChildProcess): Promise<void> {
  const signalGroup = (sig: NodeJS.Signals) => {
    try {
      if (process.platform !== "win32" && proc.pid) {
        process.kill(-proc.pid, sig);
      } else {
        proc.kill(sig);
      }
    } catch {
      // Already exited
    }
  };
  if (proc.exitCode !== null || proc.killed) {
    signalGroup("SIGKILL");
    return;
  }
  signalGroup("SIGTERM");
  await new Promise<void>((r) => {
    const t = setTimeout(() => {
      signalGroup("SIGKILL");
      r();
    }, 2000);
    proc.once("exit", () => {
      clearTimeout(t);
      signalGroup("SIGKILL");
      r();
    });
  });
}

async function wipeProfileDir(dir: string): Promise<boolean> {
  for (let attempt = 0; attempt < 12; attempt++) {
    if (!existsSync(dir)) return true;
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      if (!existsSync(dir)) return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOTEMPTY" && code !== "EBUSY" && code !== "EPERM") {
        throw err;
      }
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  return !existsSync(dir);
}
