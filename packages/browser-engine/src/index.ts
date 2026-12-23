import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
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
}

export async function snapshotUrlEphemeral(
  targetUrl: string,
  opts: SnapshotOptions = {},
): Promise<BrowserSnapshot> {
  const parsed = new URL(targetUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`ERR_BROWSER_PROTOCOL: unsupported scheme "${parsed.protocol}"`);
  }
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
      const bodyText = (document.body ? document.body.innerText : "").slice(0, ${maxTextChars});
      const els = [...document.querySelectorAll("a,button,input,select,textarea,[role]")]
        .slice(0, 40)
        .map(el => ({
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute("role") || el.tagName.toLowerCase(),
          label: (el.getAttribute("aria-label") || el.innerText || el.getAttribute("placeholder") || el.getAttribute("name") || "").trim().slice(0, 80),
          href: el.tagName.toLowerCase() === "a" ? (el.getAttribute("href") || "") : undefined
        }));
      return JSON.stringify({ title, bodyText, els, htmlHead: document.documentElement ? document.documentElement.outerHTML.slice(0, 8000) : "" });
    })()`;

    const evalRes = await send("Runtime.evaluate", { expression: expr, returnByValue: true });
    const rawVal = (evalRes.result as { value?: string } | undefined)?.value;
    if (!rawVal) {
      throw new Error("ERR_BROWSER_EVAL: empty page evaluation result.");
    }
    const page = JSON.parse(rawVal) as {
      title: string;
      bodyText: string;
      els: Array<{ tag: string; role: string; label: string; href?: string }>;
      htmlHead: string;
    };

    const captcha = detectCaptchaChallenge(`${page.title}\n${page.bodyText}\n${page.htmlHead}`);

    ws.close();
    ws = undefined;
    proc.kill("SIGTERM");
    await new Promise<void>((r) => {
      const t = setTimeout(() => {
        proc.kill("SIGKILL");
        r();
      }, 2000);
      proc.once("exit", () => {
        clearTimeout(t);
        r();
      });
    });

    if (existsSync(profileDir)) {
      rmSync(profileDir, { recursive: true, force: true });
    }
    profileWiped = !existsSync(profileDir);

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
    proc.kill("SIGKILL");
    if (existsSync(profileDir)) {
      rmSync(profileDir, { recursive: true, force: true });
    }
    throw err;
  }
}
