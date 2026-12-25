import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";

/**
 * Cryptographic Ed25519 Plugin Signing & Trust Verification (OCW-018 / v3.0.0).
 * Uses Node 22 built-in `node:crypto` — zero external dependencies.
 */
export interface PluginKeyPair {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
  readonly fingerprint: string;
}

export interface PluginSignatureEnvelope {
  readonly version: 1;
  readonly algorithm: "ed25519";
  readonly signerFingerprint: string;
  readonly publicKeyPem: string;
  readonly signedAt: string;
  readonly files: Readonly<Record<string, string>>; // relative POSIX path -> sha256 hex
  readonly signatureBase64: string;
}

export function fingerprintPublicKey(publicKeyPem: string): string {
  return createHash("sha256").update(publicKeyPem.trim(), "utf8").digest("hex").slice(0, 24);
}

export function generatePluginKeyPair(): PluginKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    publicKeyPem,
    privateKeyPem,
    fingerprint: fingerprintPublicKey(publicKeyPem),
  };
}

function collectPluginFileHashes(pluginDir: string): Record<string, string> {
  const hashes: Record<string, string> = {};
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir).sort()) {
      if (entry === "plugin.sig.json" || entry === ".git") continue;
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        const rel = relative(pluginDir, full).replace(/\\/g, "/");
        hashes[rel] = createHash("sha256").update(readFileSync(full)).digest("hex");
      }
    }
  };
  walk(pluginDir);
  return hashes;
}

function canonicalPayload(files: Readonly<Record<string, string>>, signerFingerprint: string, signedAt: string): Buffer {
  const sortedEntries = Object.keys(files)
    .sort()
    .map((k) => [k, files[k]]);
  return Buffer.from(
    JSON.stringify({ version: 1, algorithm: "ed25519", signerFingerprint, signedAt, files: sortedEntries }),
    "utf8",
  );
}

export function signPluginDirectory(
  pluginDir: string,
  privateKeyPem: string,
  publicKeyPem: string,
): PluginSignatureEnvelope {
  const files = collectPluginFileHashes(pluginDir);
  const signerFingerprint = fingerprintPublicKey(publicKeyPem);
  const signedAt = new Date().toISOString();
  const payload = canonicalPayload(files, signerFingerprint, signedAt);
  const privKey = createPrivateKey(privateKeyPem);
  const signatureBase64 = sign(null, payload, privKey).toString("base64");
  const envelope: PluginSignatureEnvelope = {
    version: 1,
    algorithm: "ed25519",
    signerFingerprint,
    publicKeyPem,
    signedAt,
    files,
    signatureBase64,
  };
  writeFileSync(join(pluginDir, "plugin.sig.json"), JSON.stringify(envelope, null, 2) + "\n", "utf8");
  return envelope;
}

export function verifyPluginSignature(
  pluginDir: string,
  options: { trustedFingerprints?: readonly string[] } = {},
): { valid: boolean; signerFingerprint: string; checkedFiles: number; reason?: string } {
  let raw: string;
  try {
    raw = readFileSync(join(pluginDir, "plugin.sig.json"), "utf8");
  } catch {
    return { valid: false, signerFingerprint: "", checkedFiles: 0, reason: "missing plugin.sig.json" };
  }
  const env = JSON.parse(raw) as PluginSignatureEnvelope;
  if (env.version !== 1 || env.algorithm !== "ed25519") {
    return { valid: false, signerFingerprint: env.signerFingerprint ?? "", checkedFiles: 0, reason: "unsupported signature format" };
  }
  const derivedFp = fingerprintPublicKey(env.publicKeyPem);
  if (derivedFp !== env.signerFingerprint) {
    return { valid: false, signerFingerprint: env.signerFingerprint, checkedFiles: 0, reason: "fingerprint mismatch" };
  }
  if (options.trustedFingerprints && !options.trustedFingerprints.includes(derivedFp)) {
    return { valid: false, signerFingerprint: derivedFp, checkedFiles: 0, reason: "untrusted signer fingerprint" };
  }

  const pubKey = createPublicKey(env.publicKeyPem);
  const payload = canonicalPayload(env.files, env.signerFingerprint, env.signedAt);
  const sigOk = verify(null, payload, pubKey, Buffer.from(env.signatureBase64, "base64"));
  if (!sigOk) {
    return { valid: false, signerFingerprint: derivedFp, checkedFiles: 0, reason: "cryptographic signature invalid" };
  }

  const currentFiles = collectPluginFileHashes(pluginDir);
  const currentKeys = Object.keys(currentFiles).sort();
  const signedKeys = Object.keys(env.files).sort();
  if (JSON.stringify(currentKeys) !== JSON.stringify(signedKeys)) {
    return { valid: false, signerFingerprint: derivedFp, checkedFiles: currentKeys.length, reason: "file list tampered (added/removed file)" };
  }
  for (const k of signedKeys) {
    if (currentFiles[k] !== env.files[k]) {
      return { valid: false, signerFingerprint: derivedFp, checkedFiles: signedKeys.length, reason: `file hash tampered: ${k}` };
    }
  }
  return { valid: true, signerFingerprint: derivedFp, checkedFiles: signedKeys.length };
}
