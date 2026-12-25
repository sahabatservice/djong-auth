# @djong/auth

Toolkit autentikasi dan kriptografi tanpa dependensi eksternal untuk Node.js 22+, dibangun sepenuhnya menggunakan `node:crypto`.

Bahasa: [English](./README.md) | **Bahasa Indonesia**

## Fitur

- **Hashing Kata Sandi (`scrypt`)**: Salt acak 16-byte, parameter biaya `N`/`r`/`p` yang dapat dikonfigurasi, format PHC, verifikasi waktu-konstan `timingSafeEqual`, deteksi `needsRehash`, serta pembatas panjang kata sandi untuk mencegah DoS.
- **JWT (`HS256`, `HS384`, `HS512`, `EdDSA` / `Ed25519`)**: Penegakan allowlist `algorithms` secara ketat, penolakan eksplisit `alg: "none"`, proteksi terhadap kebingungan kunci HMAC/asimetris, validasi klaim `exp`/`nbf`/`iss`/`aud`/`sub`, pembuatan UUID `jti` otomatis, serta `RevocationStore` in-memory berkapasitas terbatas.
- **TOTP 2FA RFC 6238**: Pembuatan secret Base32, URI provisioning `otpauth://` dengan encoding ketat, verifikasi berbasis window waktu-konstan, dan kode cadangan sekali pakai yang di-hash dengan salt.
- **OAuth 2.0 PKCE & CSRF**: Pembuatan dan verifikasi PKCE `S256` sesuai RFC 7636, serta token CSRF bertanda tangan HMAC-SHA256 yang terikat pada ID sesi.
- **Proteksi Brute-Force (`LoginLockout`)**: Jendela kegagalan bergeser, penguncian sementara otomatis, dan kapasitas kunci terbatas.
- **Zero Dependencies**: Tanpa dependensi runtime maupun development. Deklarasi TypeScript lengkap disertakan.

## Persyaratan

- Node.js `>= 22.0.0`

## Instalasi

```bash
npm install @djong/auth
```

## Penggunaan Singkat

### Hashing Kata Sandi

```js
import { hashPassword, verifyPassword, needsRehash } from '@djong/auth';

const hash = await hashPassword('kata-sandi-pengguna');
const valid = await verifyPassword('kata-sandi-pengguna', hash);

if (valid && needsRehash(hash, { N: 32768 })) {
  const upgraded = await hashPassword('kata-sandi-pengguna', { N: 32768 });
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

// Cabut token berdasarkan jti
revocations.revoke(payload.jti, 900);
```

### TOTP 2FA & Kode Cadangan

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

### Proteksi Brute-Force

```js
import { LoginLockout } from '@djong/auth';

const lockout = new LoginLockout({
  maxAttempts: 5,
  windowMs: 15 * 60 * 1000,
  lockoutMs: 15 * 60 * 1000,
  maxKeys: 10000,
});

if (lockout.isLocked('alice@example.com')) {
  throw new Error('Terlalu banyak percobaan gagal');
}

const status = lockout.recordFailure('alice@example.com');
// Setelah login berhasil:
lockout.reset('alice@example.com');
```

## Pengujian

```bash
npm test
```

## Lisensi

MIT
