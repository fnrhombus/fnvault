import { readFileSync } from "node:fs";
import {
  randomBytes,
  scryptSync,
  createCipheriv,
  createDecipheriv,
} from "node:crypto";

export interface EncryptedPayload {
  v: number;
  salt: string;
  iv: string;
  data: string;
  tag: string;
}

const ALGORITHM = "aes-256-gcm";
const KEY_LENGTH = 32;
const SALT_LENGTH = 32;
const IV_LENGTH = 16;
const AUTH_TAG_LENGTH = 16;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;

function deriveKey(password: string, salt: Buffer): Buffer {
  return scryptSync(password, salt, KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
}

/**
 * Encrypt plaintext with a password using AES-256-GCM.
 * Returns a base64-encoded JSON payload.
 */
export function encrypt(plaintext: string, password: string): string {
  const salt = randomBytes(SALT_LENGTH);
  const iv = randomBytes(IV_LENGTH);
  const key = deriveKey(password, salt);

  const cipher = createCipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });

  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  const payload: EncryptedPayload = {
    v: 1,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    data: encrypted.toString("base64"),
    tag: tag.toString("base64"),
  };

  return Buffer.from(JSON.stringify(payload)).toString("base64");
}

/**
 * Decrypt an encrypted payload string back to plaintext.
 * Throws on wrong password or tampered ciphertext.
 */
export function decrypt(encrypted: string, password: string): string {
  let payload: EncryptedPayload;
  try {
    payload = JSON.parse(
      Buffer.from(encrypted, "base64").toString("utf8"),
    ) as EncryptedPayload;
  } catch {
    throw new Error("Invalid encrypted data: could not decode payload");
  }

  if (payload.v !== 1) {
    throw new Error(`Unsupported format version: ${String(payload.v)}`);
  }

  const salt = Buffer.from(payload.salt, "base64");
  const iv = Buffer.from(payload.iv, "base64");
  const data = Buffer.from(payload.data, "base64");
  const tag = Buffer.from(payload.tag, "base64");
  const key = deriveKey(password, salt);

  const decipher = createDecipheriv(ALGORITHM, key, iv, {
    authTagLength: AUTH_TAG_LENGTH,
  });
  decipher.setAuthTag(tag);

  const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
  return decrypted.toString("utf8");
}

/**
 * Parse a .env file content string into key-value pairs.
 */
export function parseEnv(content: string): Record<string, string> {
  const result: Record<string, string> = {};

  for (const line of content.split("\n")) {
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    const eqIndex = trimmed.indexOf("=");
    if (eqIndex === -1) continue;

    const key = trimmed.slice(0, eqIndex).trim();
    let value = trimmed.slice(eqIndex + 1);

    // Handle quoted values
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    } else {
      value = value.trim();
    }

    result[key] = value;
  }

  return result;
}

/**
 * Load an encrypted .env file, decrypt it, and populate process.env.
 * Returns the parsed key-value pairs.
 */
export function loadEncrypted(
  filePath: string,
  password: string,
): Record<string, string> {
  const encrypted = readFileSync(filePath, "utf8");
  const decrypted = decrypt(encrypted, password);
  const vars = parseEnv(decrypted);

  for (const [key, value] of Object.entries(vars)) {
    if (process.env[key] === undefined) {
      process.env[key] = value;
    }
  }

  return vars;
}
