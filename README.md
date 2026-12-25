# @djong/auth

Zero-dependency authentication and cryptography toolkit for Node.js 22+, built exclusively on `node:crypto`.

Language: **English** | [Bahasa Indonesia](./README.id.md)

## Features

- **Password Hashing (`scrypt`)**: Random 16-byte salt, configurable `N`/`r`/`p` cost parameters, PHC-style encoding, constant-time `timingSafeEqual` verification, `needsRehash` detection, and password length DoS guard.
- **JWT (`HS256`, `HS384`, `HS512`, `EdDSA` / `Ed25519`)**: Strict `algorithms` allowlist enforcement, explicit `alg: "none"` rejection, HMAC/asymmetric key confusion protection, `exp`/`nbf`/`iss`/`aud`/`sub` validation, automatic `jti` UUID generation, and bounded in-memory `RevocationStore`.
- **RFC 6238 TOTP 2FA**: Base32 secret generation, strictly encoded `otpauth://` provisioning URIs, constant-time windowed verification, and salted single-use backup codes.
- **OAuth 2.0 PKCE & CSRF**: RFC 7636 `S256` PKCE verifier/challenge generation and verification, plus session-bound HMAC-SHA256 CSRF tokens.
- **Brute-Force Protection (`LoginLockout`)**: Sliding failure window, automatic temporary lockouts, and bounded key capacity.
- **Zero Dependencies**: No runtime or development dependencies. Full TypeScript declarations included.

## Requirements

- Node.js `>= 22.0.0`

## Installation

```bash
npm install @djong/auth
```

## Quick Start

### Password Hashing

```js
import { hashPassword, verifyPassword, needsRehash } from '@djong/auth';

const hash = await hashPassword('user-password');
const valid = await verifyPassword('user-password', hash);

if (valid && needsRehash(hash, { N: 32768 })) {
  const upgraded = await hashPassword('user-password', { N: 32768 });
}
```

### JWT (Ed25519 / EdDSA & HMAC)

```js
import { generateEd25519KeyPair, signJwt, verifyJwt, RevocationStore } from '@djong/auth';

const { publicKey, privateKey } = generateEd25519KeyPair();
const revocations = new RevocationStore({ maxEntries: 10000 });

const token = signJwt({ role: 'admin' }, privateKey, {
  algorithm: 'EdDSA',
  issuer: 'auth.example',
  audience: 'api',
  subject: 'user-42',
  expiresIn: 900,
  jwtId: true,
});

const { payload } = verifyJwt(token, publicKey, {
  algorithms: ['EdDSA'],
  issuer: 'auth.example',
  audience: 'api',
  revocationStore: revocations,
});

// Revoke token by jti
revocations.revoke(payload.jti, 900);
```

### TOTP 2FA & Backup Codes

```js
import {
  generateTotpSecret,
  totpUri,
  generateTotp,
  verifyTotp,
  generateBackupCodes,
  hashBackupCode,
  verifyBackupCode,
} from '@djong/auth';

const secret = generateTotpSecret();
const uri = totpUri({ secret, account: 'alice@example.com', issuer: 'MyApp' });

const code = generateTotp(secret);
const ok = verifyTotp(secret, code, { window: 1 });

const backupCodes = generateBackupCodes(8);
const storedHashes = backupCodes.map(hashBackupCode);
const check = verifyBackupCode(backupCodes[0], storedHashes);
if (check.valid) {
  storedHashes.splice(check.index, 1);
}
```

### OAuth 2.0 PKCE & CSRF

```js
import { generatePkce, verifyPkce, generateCsrfToken, verifyCsrfToken } from '@djong/auth';

const { verifier, challenge, method } = generatePkce();
const pkceValid = verifyPkce(verifier, challenge);

const csrf = generateCsrfToken(process.env.CSRF_SECRET, sessionId);
const csrfValid = verifyCsrfToken(csrf, process.env.CSRF_SECRET, sessionId);
```

### Brute-Force Lockout

```js
import { LoginLockout } from '@djong/auth';

const lockout = new LoginLockout({
  maxAttempts: 5,
  windowMs: 15 * 60 * 1000,
  lockoutMs: 15 * 60 * 1000,
  maxKeys: 10000,
});

if (lockout.isLocked('alice@example.com')) {
  throw new Error('Too many failed attempts');
}

const status = lockout.recordFailure('alice@example.com');
// On successful login:
lockout.reset('alice@example.com');
```

## Testing

```bash
npm test
```

## License

MIT
