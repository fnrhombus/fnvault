# fnvault

**Encrypt your .env. Commit it. Sleep well.**

[![npm version](https://img.shields.io/npm/v/fnvault)](https://www.npmjs.com/package/fnvault)
[![license](https://img.shields.io/npm/l/fnvault)](https://github.com/fnrhombus/fnvault/blob/main/LICENSE)

```bash
npx fnvault encrypt    # .env -> .env.encrypted (safe to commit)
npx fnvault decrypt    # .env.encrypted -> .env (restore locally)
```

```typescript
import { encrypt, decrypt, loadEncrypted } from "fnvault";

const encrypted = encrypt(envContent, password);
const decrypted = decrypt(encrypted, password);

// Load encrypted env file into process.env
loadEncrypted(".env.encrypted", password);
```

## The problem

Your `.env` has secrets. You can't commit it. So you:

- Paste secrets in Slack DMs
- Maintain a shared 1Password vault nobody updates
- Run `cp .env.example .env` and fill in 12 values by hand
- Set up HashiCorp Vault for a 3-person team

You just want to encrypt `.env`, commit the encrypted version, and move on. That's what fnvault does.

## Install

```bash
npm install fnvault       # library
npx fnvault --help        # CLI (no install needed)
```

## CLI

```bash
# Encrypt (interactive password prompt)
npx fnvault encrypt

# Decrypt
npx fnvault decrypt

# Custom files
npx fnvault encrypt --input .env.prod --output .env.prod.encrypted

# Password from file (good for CI)
npx fnvault encrypt --password-file .env.key

# Password from env var (good for CI)
FNVAULT_PASSWORD=secret npx fnvault encrypt
```

### Password resolution order

1. `--password-file <file>` flag
2. `FNVAULT_PASSWORD` environment variable
3. Interactive terminal prompt

## Library API

```typescript
import { encrypt, decrypt, loadEncrypted, parseEnv } from "fnvault";

// Encrypt a string
const encrypted = encrypt(envContent, password);

// Decrypt a string
const decrypted = decrypt(encrypted, password);

// Load encrypted .env and populate process.env (like dotenv)
const vars = loadEncrypted(".env.encrypted", password);

// Parse .env format into key-value pairs
const parsed = parseEnv("FOO=bar\nBAZ=qux");
```

## Encryption

Standard, boring crypto. No custom algorithms.

- **AES-256-GCM** (authenticated encryption)
- **scrypt** key derivation (N=16384, r=8, p=1) with 32-byte random salt
- **16-byte random IV** per encryption
- Output: base64-encoded JSON with version field for future-proofing

```
{ "v": 1, "salt": "...", "iv": "...", "data": "...", "tag": "..." }
```

Same plaintext + same password = different ciphertext every time (random salt and IV).

## Comparison

| Feature | fnvault | dotenv | dotenvx | secure-env | Vault |
|---|---|---|---|---|---|
| Encrypt .env files | ✅ | ❌ | ✅ | ✅ | ✅ |
| Zero dependencies | ✅ | ✅ | ❌ | ❌ | ❌ |
| No account needed | ✅ | ✅ | ❌ | ✅ | ❌ |
| No cloud | ✅ | ✅ | ❌ | ✅ | ❌ |
| Authenticated encryption (GCM) | ✅ | N/A | ✅ | ❌ | ✅ |
| Load into process.env | ✅ | ✅ | ✅ | ✅ | ✅ |
| Single CLI command | ✅ | ❌ | ✅ | ❌ | ❌ |
| npm package size | tiny | small | large | small | huge |

## Workflow

```bash
# One-time setup
echo ".env" >> .gitignore
echo ".env.key" >> .gitignore

# Encrypt before committing
npx fnvault encrypt --password-file .env.key
git add .env.encrypted
git commit -m "update encrypted env"

# New team member / fresh clone
npx fnvault decrypt --password-file .env.key
```

Share the password (or `.env.key` file) through a secure channel once. The encrypted file lives in git.

## Full docs

See the [wiki](https://github.com/fnrhombus/fnvault/wiki) for detailed documentation.

## Support

- [GitHub Sponsors](https://github.com/sponsors/fnrhombus)
- [Buy Me a Coffee](https://buymeacoffee.com/fnrhombus)

## License

MIT
