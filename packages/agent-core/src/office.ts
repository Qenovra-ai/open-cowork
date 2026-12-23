import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  resolveSafeFilePath,
  type AuthorizedMount,
  type SandboxDriver,
  type SandboxSession,
} from "../../sandbox-drivers/src/index.ts";

export type OfficeFormat = "docx" | "xlsx" | "pptx" | "pdf";

export interface OfficeDocSpec {
  readonly format: OfficeFormat;
  readonly filename: string; // workspace-relative output path
  readonly title?: string;
  readonly paragraphs?: readonly string[];
  readonly sheetName?: string;
  readonly rows?: ReadonlyArray<ReadonlyArray<string | number>>;
  readonly slides?: ReadonlyArray<{ title: string; bullets: readonly string[] }>;
}

const SCRIPT_PATH = join(dirname(fileURLToPath(import.meta.url)), "office_gen.py");

const VALID_OFFICE_FORMATS = new Set<OfficeFormat>(["docx", "xlsx", "pptx", "pdf"]);

/**
 * Generates real `.docx`, `.xlsx`, `.pptx`, or `.pdf` deliverables STRICTLY
 * inside the isolated `bubblewrap` sandbox (OCW-024).
 */
export async function generateOfficeDeliverable(
  driver: SandboxDriver,
  session: SandboxSession,
  mount: AuthorizedMount,
  spec: OfficeDocSpec,
): Promise<{ hostPath: string; vmPath: string; bytes: number; format: OfficeFormat }> {
  if (!VALID_OFFICE_FORMATS.has(spec.format)) {
    throw new Error(`ERR_OFFICE_FORMAT_INVALID: unsupported format "${String(spec.format)}".`);
  }
  if (!spec.filename || spec.filename.startsWith("/") || spec.filename.includes("\0")) {
    throw new Error("ERR_OFFICE_FILENAME_INVALID: filename must be workspace-relative.");
  }
  const safeHostPath = resolveSafeFilePath(mount, spec.filename, "write");
  if (!safeHostPath.toLowerCase().endsWith(`.${spec.format}`)) {
    throw new Error(`ERR_OFFICE_FILENAME_INVALID: output filename must end with ".${spec.format}".`);
  }
  const rel = safeHostPath.slice(mount.hostPath.length + 1);
  const vmOutPath = `${mount.vmPath}/${rel}`;
  const scriptB64 = readFileSync(SCRIPT_PATH).toString("base64");
  const specB64 = Buffer.from(JSON.stringify(spec), "utf8").toString("base64");

  const pyCmd = [
    "import base64, io, json, sys",
    `src = base64.b64decode("${scriptB64}").decode("utf-8")`,
    `spec = json.loads(base64.b64decode("${specB64}").decode("utf-8"))`,
    `sys.argv = ["office_gen.py", str(spec["format"]), ${JSON.stringify(vmOutPath)}]`,
    "sys.stdin = io.StringIO(json.dumps(spec))",
    'exec(compile(src, "office_gen.py", "exec"), {"__name__": "__main__"})',
  ].join("; ");

  const res = await driver.spawn(session, {
    command: "/usr/bin/python3",
    args: ["-c", pyCmd],
    cwdLabel: mount.label,
    timeoutMs: 20_000,
  });
  if (res.exitCode !== 0) {
    throw new Error(`ERR_OFFICE_GEN: ${res.stderr.trim() || res.stdout.trim()}`);
  }
  const bytes = readFileSync(safeHostPath).byteLength;
  return { hostPath: safeHostPath, vmPath: vmOutPath, bytes, format: spec.format };
}
