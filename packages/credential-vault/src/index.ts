import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync,
} from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

/**
 * Host-only Credential Vault (OCW-014 / REQ-KEY-002).
 *
 * Raw secrets MUST NEVER enter sandbox environments, prompt contexts, or logs.
 * Config files reference secrets exclusively via `secret_ref://` URIs.
 */
export interface SecretRef {
  readonly scheme: "env" | "vault";
  readonly target: string;
  readonly raw: string;
}

const SECRET_REF_RE = /^secret_ref:\/\/(env|vault)\/([A-Za-z0-9_.:/-]+)$/;

export function parseSecretRef(uri: string): SecretRef {
  const m = SECRET_REF_RE.exec(uri);
  if (!m || !m[1] || !m[2]) {
    throw new Error(
      `Invalid secret_ref URI "${uri}". Expected secret_ref://env/<VAR> or secret_ref://vault/<alias>.`,
    );
  }
  return { scheme: m[1] as "env" | "vault", target: m[2], raw: uri };
}

export function isSecretRef(value: string): boolean {
  return SECRET_REF_RE.test(value);
}

interface EncryptedVaultFile {
  version: 1;
  saltHex: string;
  ivHex: string;
  tagHex: string;
  ciphertextHex: string;
}

const COMMON_SECRET_PATTERNS: readonly RegExp[] = [
  /sk-ant-[A-Za-z0-9_-]{12,}/g,
  /sk-[A-Za-z0-9_-]{20,}/g,
  /AIza[0-9A-Za-z_-]{20,}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /xox[baprs]-[A-Za-z0-9-]{12,}/g,
  /ocw_vk_[A-Za-z0-9_-]{16,}/g,
];

export class SecretScrubber {
  private readonly secrets = new Set<string>();

  register(secret: string): void {
    if (secret.length >= 6) {
      this.secrets.add(secret);
    }
  }

  scrub(input: string): string {
    let out = input;
    for (const secret of this.secrets) {
      if (out.includes(secret)) {
        out = out.split(secret).join("[REDACTED]");
      }
    }
    for (const pattern of COMMON_SECRET_PATTERNS) {
      out = out.replace(pattern, "[REDACTED]");
    }
    return out;
  }
}

export interface CredentialVaultOptions {
  readonly vaultPath?: string;
  readonly passphrase?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
}

export class CredentialVault {
  private readonly vaultPath: string | undefined;
  private readonly passphrase: string | undefined;
  private readonly env: Readonly<Record<string, string | undefined>>;
  private readonly entries = new Map<string, string>();
  readonly scrubber = new SecretScrubber();

  constructor(options: CredentialVaultOptions = {}) {
    this.vaultPath = options.vaultPath;
    this.passphrase = options.passphrase;
    this.env = options.env ?? process.env;
    if (this.vaultPath && existsSync(this.vaultPath)) {
      if (!this.passphrase) {
        throw new Error(
          `Vault file exists at ${this.vaultPath} but no passphrase was provided.`,
        );
      }
      this.load();
    }
  }

  set(alias: string, secretValue: string): void {
    if (!/^[A-Za-z0-9_.:/-]+$/.test(alias)) {
      throw new Error(`Invalid vault alias: "${alias}"`);
    }
    if (!secretValue) {
      throw new Error(`Secret value for "${alias}" must not be empty.`);
    }
    this.entries.set(alias, secretValue);
    this.scrubber.register(secretValue);
  }

  delete(alias: string): boolean {
    return this.entries.delete(alias);
  }

  listAliases(): string[] {
    return [...this.entries.keys()].sort();
  }

  resolve(refUri: string): string {
    const ref = parseSecretRef(refUri);
    let value: string | undefined;
    if (ref.scheme === "env") {
      value = this.env[ref.target];
    } else {
      value = this.entries.get(ref.target);
    }
    if (!value) {
      throw new Error(`Secret not found for reference: ${ref.raw}`);
    }
    this.scrubber.register(value);
    return value;
  }

  resolveOptional(refUri: string): string | undefined {
    try {
      return this.resolve(refUri);
    } catch {
      return undefined;
    }
  }

  save(): void {
    if (!this.vaultPath || !this.passphrase) {
      throw new Error("vaultPath and passphrase are required to persist vault.");
    }
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = scryptSync(this.passphrase, salt, 32, { N: 16384, r: 8, p: 1 });
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const plaintext = JSON.stringify(Object.fromEntries(this.entries));
    const ciphertext = Buffer.concat([
      cipher.update(plaintext, "utf8"),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();

    const payload: EncryptedVaultFile = {
      version: 1,
      saltHex: salt.toString("hex"),
      ivHex: iv.toString("hex"),
      tagHex: tag.toString("hex"),
      ciphertextHex: ciphertext.toString("hex"),
    };

    const dir = dirname(this.vaultPath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${this.vaultPath}.tmp.${process.pid}.${randomBytes(6).toString("hex")}`;
    try {
      writeFileSync(tmpPath, JSON.stringify(payload, null, 2), {
        encoding: "utf8",
        mode: 0o600,
      });
      chmodSync(tmpPath, 0o600);
      renameSync(tmpPath, this.vaultPath);
      chmodSync(this.vaultPath, 0o600);
    } catch (err) {
      rmSync(tmpPath, { force: true });
      throw err;
    }
  }

  private load(): void {
    const raw = readFileSync(this.vaultPath!, "utf8");
    const parsed = JSON.parse(raw) as EncryptedVaultFile;
    if (parsed.version !== 1) {
      throw new Error(`Unsupported vault version: ${String(parsed.version)}`);
    }
    const salt = Buffer.from(parsed.saltHex, "hex");
    const iv = Buffer.from(parsed.ivHex, "hex");
    const tag = Buffer.from(parsed.tagHex, "hex");
    const ciphertext = Buffer.from(parsed.ciphertextHex, "hex");
    const key = scryptSync(this.passphrase!, salt, 32, { N: 16384, r: 8, p: 1 });
    let plaintext: string;
    try {
      const decipher = createDecipheriv("aes-256-gcm", key, iv);
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([
        decipher.update(ciphertext),
        decipher.final(),
      ]).toString("utf8");
    } catch {
      throw new Error("ERR_VAULT_DECRYPT: failed to unlock vault (invalid passphrase or tampered file).");
    }
    const obj = JSON.parse(plaintext) as Record<string, string>;
    this.entries.clear();
    for (const [k, v] of Object.entries(obj)) {
      this.entries.set(k, v);
      this.scrubber.register(v);
    }
  }
}
