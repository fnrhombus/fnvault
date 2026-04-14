import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { writeFileSync, unlinkSync, existsSync, mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { encrypt, decrypt, parseEnv, loadEncrypted } from "fnvault";

describe("encrypt / decrypt", () => {
  it("round-trips correctly", () => {
    const original = "DATABASE_URL=postgres://localhost:5432/mydb\nSECRET=hunter2";
    const encrypted = encrypt(original, "password123");
    const decrypted = decrypt(encrypted, "password123");
    expect(decrypted).toBe(original);
  });

  it("handles empty string", () => {
    const encrypted = encrypt("", "password");
    const decrypted = decrypt(encrypted, "password");
    expect(decrypted).toBe("");
  });

  it("throws on wrong password", () => {
    const encrypted = encrypt("SECRET=value", "correct-password");
    expect(() => decrypt(encrypted, "wrong-password")).toThrow();
  });

  it("throws on tampered ciphertext", () => {
    const encrypted = encrypt("SECRET=value", "password");
    const payload = JSON.parse(
      Buffer.from(encrypted, "base64").toString("utf8"),
    );
    // Tamper with the data
    const dataBytes = Buffer.from(payload.data, "base64");
    dataBytes[0] = dataBytes[0] ^ 0xff;
    payload.data = dataBytes.toString("base64");
    const tampered = Buffer.from(JSON.stringify(payload)).toString("base64");
    expect(() => decrypt(tampered, "password")).toThrow();
  });

  it("throws on tampered auth tag", () => {
    const encrypted = encrypt("SECRET=value", "password");
    const payload = JSON.parse(
      Buffer.from(encrypted, "base64").toString("utf8"),
    );
    const tagBytes = Buffer.from(payload.tag, "base64");
    tagBytes[0] = tagBytes[0] ^ 0xff;
    payload.tag = tagBytes.toString("base64");
    const tampered = Buffer.from(JSON.stringify(payload)).toString("base64");
    expect(() => decrypt(tampered, "password")).toThrow();
  });

  it("different passwords produce different ciphertext", () => {
    const plaintext = "SECRET=value";
    const a = encrypt(plaintext, "password-a");
    const b = encrypt(plaintext, "password-b");
    expect(a).not.toBe(b);
  });

  it("same plaintext + same password produces different ciphertext (random salt/IV)", () => {
    const plaintext = "SECRET=value";
    const password = "same-password";
    const a = encrypt(plaintext, password);
    const b = encrypt(plaintext, password);
    expect(a).not.toBe(b);
    // Both should decrypt to the same value
    expect(decrypt(a, password)).toBe(plaintext);
    expect(decrypt(b, password)).toBe(plaintext);
  });

  it("handles unicode values", () => {
    const original = "GREETING=こんにちは世界\nEMOJI=🔒🔑";
    const encrypted = encrypt(original, "password");
    const decrypted = decrypt(encrypted, "password");
    expect(decrypted).toBe(original);
  });

  it("handles large content", () => {
    const original = "KEY=" + "x".repeat(100_000);
    const encrypted = encrypt(original, "password");
    const decrypted = decrypt(encrypted, "password");
    expect(decrypted).toBe(original);
  });

  it("handles binary-ish values", () => {
    const original =
      "BINARY=" +
      Buffer.from([0, 1, 2, 255, 254, 253, 128, 127]).toString("base64");
    const encrypted = encrypt(original, "password");
    const decrypted = decrypt(encrypted, "password");
    expect(decrypted).toBe(original);
  });

  it("handles multiline values", () => {
    const original = 'CERT="-----BEGIN CERT-----\nABC123\n-----END CERT-----"';
    const encrypted = encrypt(original, "password");
    const decrypted = decrypt(encrypted, "password");
    expect(decrypted).toBe(original);
  });

  it("throws on invalid base64 input", () => {
    expect(() => decrypt("not-valid-base64!!!", "password")).toThrow();
  });

  it("throws on unsupported version", () => {
    const payload = { v: 99, salt: "", iv: "", data: "", tag: "" };
    const encoded = Buffer.from(JSON.stringify(payload)).toString("base64");
    expect(() => decrypt(encoded, "password")).toThrow(/version/i);
  });
});

describe("parseEnv", () => {
  it("parses basic KEY=VALUE", () => {
    expect(parseEnv("FOO=bar\nBAZ=qux")).toEqual({ FOO: "bar", BAZ: "qux" });
  });

  it("handles double-quoted values", () => {
    expect(parseEnv('FOO="hello world"')).toEqual({ FOO: "hello world" });
  });

  it("handles single-quoted values", () => {
    expect(parseEnv("FOO='hello world'")).toEqual({ FOO: "hello world" });
  });

  it("ignores comments", () => {
    expect(parseEnv("# this is a comment\nFOO=bar")).toEqual({ FOO: "bar" });
  });

  it("ignores empty lines", () => {
    expect(parseEnv("\n\nFOO=bar\n\nBAZ=qux\n\n")).toEqual({
      FOO: "bar",
      BAZ: "qux",
    });
  });

  it("trims whitespace from keys", () => {
    expect(parseEnv("  FOO  =bar")).toEqual({ FOO: "bar" });
  });

  it("trims unquoted value whitespace", () => {
    expect(parseEnv("FOO=  bar  ")).toEqual({ FOO: "bar" });
  });

  it("preserves whitespace inside quotes", () => {
    expect(parseEnv('FOO="  bar  "')).toEqual({ FOO: "  bar  " });
  });

  it("handles empty values", () => {
    expect(parseEnv("FOO=")).toEqual({ FOO: "" });
  });

  it("handles values with equals signs", () => {
    expect(parseEnv("URL=postgres://host:5432/db?opt=val")).toEqual({
      URL: "postgres://host:5432/db?opt=val",
    });
  });

  it("returns empty object for empty content", () => {
    expect(parseEnv("")).toEqual({});
  });

  it("skips lines without equals sign", () => {
    expect(parseEnv("NOEQ\nFOO=bar")).toEqual({ FOO: "bar" });
  });
});

describe("loadEncrypted", () => {
  let tmpDir: string;
  let envFile: string;
  const savedEnv: Record<string, string | undefined> = {};

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "fnvault-test-"));
    envFile = join(tmpDir, ".env.encrypted");
    // Save env vars we might set
    savedEnv.TEST_LOAD_A = process.env.TEST_LOAD_A;
    savedEnv.TEST_LOAD_B = process.env.TEST_LOAD_B;
  });

  afterEach(() => {
    // Restore env vars
    for (const [key, val] of Object.entries(savedEnv)) {
      if (val === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = val;
      }
    }
    if (existsSync(envFile)) unlinkSync(envFile);
  });

  it("populates process.env and returns parsed vars", () => {
    const content = "TEST_LOAD_A=hello\nTEST_LOAD_B=world";
    const encrypted = encrypt(content, "pw");
    writeFileSync(envFile, encrypted);

    const result = loadEncrypted(envFile, "pw");
    expect(result).toEqual({ TEST_LOAD_A: "hello", TEST_LOAD_B: "world" });
    expect(process.env.TEST_LOAD_A).toBe("hello");
    expect(process.env.TEST_LOAD_B).toBe("world");
  });

  it("does not overwrite existing env vars", () => {
    process.env.TEST_LOAD_A = "existing";
    const content = "TEST_LOAD_A=new\nTEST_LOAD_B=world";
    const encrypted = encrypt(content, "pw");
    writeFileSync(envFile, encrypted);

    const result = loadEncrypted(envFile, "pw");
    expect(result).toEqual({ TEST_LOAD_A: "new", TEST_LOAD_B: "world" });
    expect(process.env.TEST_LOAD_A).toBe("existing"); // not overwritten
    expect(process.env.TEST_LOAD_B).toBe("world");
  });
});

describe("CLI", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "fnvault-cli-"));
  });

  afterEach(() => {
    for (const f of [".env", ".env.encrypted", ".env.prod", ".env.key"]) {
      const p = join(tmpDir, f);
      if (existsSync(p)) unlinkSync(p);
    }
  });

  const cliPath = join(__dirname, "../../core/dist/cli.js");

  function runCli(
    args: string[],
    opts?: { cwd?: string; env?: Record<string, string> },
  ): string {
    return execFileSync("node", [cliPath, ...args], {
      cwd: opts?.cwd ?? tmpDir,
      env: { ...process.env, ...opts?.env },
      encoding: "utf8",
      timeout: 30000,
    });
  }

  it("shows help", () => {
    const output = runCli(["--help"]);
    expect(output).toContain("fnvault");
    expect(output).toContain("encrypt");
    expect(output).toContain("decrypt");
  });

  it("shows version", () => {
    const output = runCli(["--version"]);
    expect(output).toMatch(/fnvault v\d+\.\d+\.\d+/);
  });

  it("encrypts and decrypts a file", () => {
    const envContent = "API_KEY=secret123\nDB_URL=postgres://localhost/db";
    writeFileSync(join(tmpDir, ".env"), envContent);
    writeFileSync(join(tmpDir, ".env.key"), "test-password");

    runCli(["encrypt", "--password-file", ".env.key"], { cwd: tmpDir });
    expect(existsSync(join(tmpDir, ".env.encrypted"))).toBe(true);

    // Remove .env and decrypt
    unlinkSync(join(tmpDir, ".env"));
    runCli(["decrypt", "--password-file", ".env.key"], { cwd: tmpDir });

    const { readFileSync: rfs } = require("node:fs");
    const decrypted = rfs(join(tmpDir, ".env"), "utf8");
    expect(decrypted).toBe(envContent);
  });

  it("supports custom input/output", () => {
    const content = "CUSTOM=true";
    writeFileSync(join(tmpDir, ".env.prod"), content);
    writeFileSync(join(tmpDir, ".env.key"), "pw");

    runCli(
      [
        "encrypt",
        "--input",
        ".env.prod",
        "--output",
        ".env.prod.enc",
        "--password-file",
        ".env.key",
      ],
      { cwd: tmpDir },
    );
    expect(existsSync(join(tmpDir, ".env.prod.enc"))).toBe(true);

    runCli(
      [
        "decrypt",
        "--input",
        ".env.prod.enc",
        "--output",
        ".env.prod.dec",
        "--password-file",
        ".env.key",
      ],
      { cwd: tmpDir },
    );

    const { readFileSync: rfs } = require("node:fs");
    expect(rfs(join(tmpDir, ".env.prod.dec"), "utf8")).toBe(content);
  });

  it("supports FNVAULT_PASSWORD env var", () => {
    writeFileSync(join(tmpDir, ".env"), "VAR=value");
    runCli(["encrypt"], { cwd: tmpDir, env: { FNVAULT_PASSWORD: "envpw" } });
    expect(existsSync(join(tmpDir, ".env.encrypted"))).toBe(true);

    unlinkSync(join(tmpDir, ".env"));
    runCli(["decrypt"], { cwd: tmpDir, env: { FNVAULT_PASSWORD: "envpw" } });

    const { readFileSync: rfs } = require("node:fs");
    expect(rfs(join(tmpDir, ".env"), "utf8")).toBe("VAR=value");
  });

  it("fails on wrong password", () => {
    writeFileSync(join(tmpDir, ".env"), "SECRET=val");
    runCli(["encrypt"], { cwd: tmpDir, env: { FNVAULT_PASSWORD: "right" } });

    unlinkSync(join(tmpDir, ".env"));
    expect(() =>
      runCli(["decrypt"], { cwd: tmpDir, env: { FNVAULT_PASSWORD: "wrong" } }),
    ).toThrow();
  });

  it("fails when input file missing", () => {
    expect(() =>
      runCli(["encrypt"], {
        cwd: tmpDir,
        env: { FNVAULT_PASSWORD: "pw" },
      }),
    ).toThrow();
  });
});
