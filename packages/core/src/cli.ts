import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { createInterface } from "node:readline";
import { encrypt, decrypt } from "./index.js";

function printVersion(): void {
  const pkg = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  ) as { version: string };
  console.log(`fnvault v${pkg.version}`);
}

function printHelp(): void {
  console.log(`fnvault - Encrypt .env files for safe git commits

Usage:
  fnvault encrypt [options]   Encrypt a .env file
  fnvault decrypt [options]   Decrypt an encrypted .env file
  fnvault --help              Show this help
  fnvault --version           Show version

Options:
  --input <file>          Input file (default: .env for encrypt, .env.encrypted for decrypt)
  --output <file>         Output file (default: .env.encrypted for encrypt, .env for decrypt)
  --password-file <file>  Read password from a file

Environment:
  FNVAULT_PASSWORD        Password via environment variable

If no password is provided, you will be prompted interactively.`);
}

function parseArgs(argv: string[]): {
  command: string | undefined;
  input: string | undefined;
  output: string | undefined;
  passwordFile: string | undefined;
  help: boolean;
  version: boolean;
} {
  const result = {
    command: undefined as string | undefined,
    input: undefined as string | undefined,
    output: undefined as string | undefined,
    passwordFile: undefined as string | undefined,
    help: false,
    version: false,
  };

  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    switch (arg) {
      case "--help":
      case "-h":
        result.help = true;
        break;
      case "--version":
      case "-v":
        result.version = true;
        break;
      case "--input":
        result.input = argv[++i];
        break;
      case "--output":
        result.output = argv[++i];
        break;
      case "--password-file":
        result.passwordFile = argv[++i];
        break;
      default:
        if (!arg.startsWith("-") && result.command === undefined) {
          result.command = arg;
        }
    }
    i++;
  }

  return result;
}

async function promptPassword(prompt: string): Promise<string> {
  return new Promise((resolve) => {
    const rl = createInterface({
      input: process.stdin,
      output: process.stderr,
    });

    // Suppress echo by writing to stderr directly
    process.stderr.write(prompt);
    rl.once("line", (line) => {
      rl.close();
      process.stderr.write("\n");
      resolve(line);
    });
  });
}

async function resolvePassword(
  passwordFile: string | undefined,
): Promise<string> {
  // 1. --password-file
  if (passwordFile) {
    return readFileSync(passwordFile, "utf8").trim();
  }

  // 2. FNVAULT_PASSWORD env var
  if (process.env.FNVAULT_PASSWORD) {
    return process.env.FNVAULT_PASSWORD;
  }

  // 3. Interactive prompt
  if (!process.stdin.isTTY) {
    console.error(
      "Error: No password provided. Use --password-file, FNVAULT_PASSWORD, or run interactively.",
    );
    process.exit(1);
  }

  const password = await promptPassword("Password: ");
  if (!password) {
    console.error("Error: Password cannot be empty.");
    process.exit(1);
  }
  return password;
}

function checkGitignore(file: string): void {
  if (!existsSync(".gitignore")) {
    console.log(`\nTip: Add '${file}' to .gitignore to keep it out of git.`);
    return;
  }

  const gitignore = readFileSync(".gitignore", "utf8");
  const lines = gitignore.split("\n").map((l) => l.trim());

  // Check if the file is covered by any gitignore pattern
  const covered = lines.some(
    (line) =>
      line === file ||
      line === `/${file}` ||
      (line === ".env" && file === ".env") ||
      (line === ".env.*" && file.startsWith(".env.") && file !== ".env.example"),
  );

  if (!covered) {
    console.log(`\nTip: Add '${file}' to .gitignore to keep it out of git.`);
  }
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));

  if (args.help) {
    printHelp();
    process.exit(0);
  }

  if (args.version) {
    printVersion();
    process.exit(0);
  }

  if (!args.command) {
    printHelp();
    process.exit(1);
  }

  if (args.command === "encrypt") {
    const input = args.input ?? ".env";
    const output = args.output ?? ".env.encrypted";

    if (!existsSync(input)) {
      console.error(`Error: Input file '${input}' not found.`);
      process.exit(1);
    }

    const password = await resolvePassword(args.passwordFile);
    const plaintext = readFileSync(input, "utf8");
    const encrypted = encrypt(plaintext, password);

    writeFileSync(output, encrypted, "utf8");
    console.log(`Encrypted ${input} -> ${output}`);
    checkGitignore(input);
  } else if (args.command === "decrypt") {
    const input = args.input ?? ".env.encrypted";
    const output = args.output ?? ".env";

    if (!existsSync(input)) {
      console.error(`Error: Input file '${input}' not found.`);
      process.exit(1);
    }

    const password = await resolvePassword(args.passwordFile);
    const encrypted = readFileSync(input, "utf8");

    try {
      const decrypted = decrypt(encrypted, password);
      writeFileSync(output, decrypted, "utf8");
      console.log(`Decrypted ${input} -> ${output}`);
    } catch (err) {
      console.error(
        `Error: Decryption failed. Wrong password or corrupted file.`,
      );
      process.exit(1);
    }
  } else {
    console.error(`Unknown command: ${args.command}`);
    printHelp();
    process.exit(1);
  }
}

main();
