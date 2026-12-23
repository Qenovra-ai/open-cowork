/**
 * Sandboxed Artifacts & Unified Diff Pipeline (OCW-024 / TEST-ART-01).
 *
 * - Produces clean line-level unified diffs so users review exact changes before approval.
 * - Wraps interactive HTML deliverables inside strict CSP (`connect-src 'none'`) and
 *   null-origin `iframe sandbox="allow-scripts"` containers preventing network exfil.
 */
export interface DiffLine {
  readonly type: "ctx" | "add" | "del";
  readonly text: string;
}

export function buildLineDiff(before: string, after: string): {
  lines: DiffLine[];
  added: number;
  removed: number;
  unified: string;
} {
  const a = before.split("\n");
  const b = after.split("\n");
  const lines: DiffLine[] = [];
  let added = 0;
  let removed = 0;
  let i = 0;
  let j = 0;

  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      lines.push({ type: "ctx", text: a[i]! });
      i += 1;
      j += 1;
    } else if (j < b.length && (i >= a.length || !a.slice(i, i + 4).includes(b[j]!))) {
      lines.push({ type: "add", text: b[j]! });
      added += 1;
      j += 1;
    } else if (i < a.length) {
      lines.push({ type: "del", text: a[i]! });
      removed += 1;
      i += 1;
    }
  }

  const unified = lines
    .map((l) => (l.type === "add" ? `+ ${l.text}` : l.type === "del" ? `- ${l.text}` : `  ${l.text}`))
    .join("\n");
  return { lines, added, removed, unified };
}

export const ARTIFACT_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

function escapeHtmlAttr(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

/**
 * Wraps untrusted/generated HTML into a standalone sandboxed document with strict CSP
 * (`connect-src 'none'`) and returns both the document HTML and iframe embed tag.
 */
export function packageSandboxedArtifact(title: string, innerHtml: string): {
  csp: string;
  documentHtml: string;
  iframeMarkup: string;
} {
  const safeTitle = escapeHtmlAttr(title);
  const documentHtml = [
    "<!doctype html>",
    '<html lang="en"><head>',
    '<meta charset="utf-8" />',
    `<meta http-equiv="Content-Security-Policy" content="${escapeHtmlAttr(ARTIFACT_CSP)}" />`,
    `<title>${safeTitle}</title>`,
    "</head><body>",
    innerHtml,
    "</body></html>",
  ].join("\n");

  const iframeMarkup = `<iframe title="${safeTitle}" sandbox="allow-scripts" referrerpolicy="no-referrer" srcdoc="${escapeHtmlAttr(documentHtml)}"></iframe>`;
  return { csp: ARTIFACT_CSP, documentHtml, iframeMarkup };
}
