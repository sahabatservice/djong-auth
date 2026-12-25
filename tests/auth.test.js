import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  hashPassword,
  verifyPassword,
  needsRehash,
  generateEd25519KeyPair,
  signJwt,
  verifyJwt,
  RevocationStore,
  generateTotpSecret,
  totpUri,
  generateTotp,
  verifyTotp,
  generateBackupCodes,
  hashBackupCode,
  verifyBackupCode,
  generatePkce,
  verifyPkce,
  generateCsrfToken,
  verifyCsrfToken,
  LoginLockout,
} from '../src/index.js';

describe('password hashing (scrypt)', () => {
  it('1. hashes and verifies a password with default parameters', async () => {
    const hash = await hashPassword('correct-horse-battery-staple');
    assert.match(hash, /^\$scrypt\$N=16384,r=8,p=1\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/);
    assert.equal(await verifyPassword('correct-horse-battery-staple', hash), true);
  });

  it('2. produces unique salted hashes for identical passwords', async () => {
    const h1 = await hashPassword('same-password', { N: 1024 });
    const h2 = await hashPassword('same-password', { N: 1024 });
    assert.notEqual(h1, h2);
    assert.equal(await verifyPassword('same-password', h1), true);
    assert.equal(await verifyPassword('same-password', h2), true);
  });

  it('3. rejects wrong passwords and malformed hash strings', async () => {
    const hash = await hashPassword('secret-123', { N: 1024 });
    assert.equal(await verifyPassword('secret-124', hash), false);
    assert.equal(await verifyPassword('secret-123', 'not-a-valid-hash'), false);
    assert.equal(await verifyPassword('secret-123', '$scrypt$N=999,r=8,p=1$abc$def'), false);
  });

  it('4. detects when a hash needs rehashing for upgraded cost parameters', async () => {
    const hash = await hashPassword('upgrade-me', { N: 1024, r: 8, p: 1, keyLength: 32 });
    assert.equal(needsRehash(hash, { N: 1024, r: 8, p: 1, keyLength: 32 }), false);
    assert.equal(needsRehash(hash, { N: 16384, r: 8, p: 1, keyLength: 32 }), true);
    assert.equal(needsRehash(hash, { N: 1024, r: 8, p: 1, keyLength: 64 }), true);
    assert.equal(needsRehash('malformed'), true);
  });

  it('5. enforces maximum password length guard against DoS', async () => {
    const oversized = 'a'.repeat(1025);
    await assert.rejects(() => hashPassword(oversized), RangeError);
    const validHash = await hashPassword('ok', { N: 1024 });
    await assert.rejects(() => verifyPassword(oversized, validHash), RangeError);
  });
});

describe('JWT (HS256/HS384/HS512 & EdDSA Ed25519)', () => {
  const hmacSecret = 'super-secret-signing-key-2026';

  it('6. signs and verifies HS256 and HS512 tokens', () => {
    const token256 = signJwt({ role: 'admin' }, hmacSecret, {
      algorithm: 'HS256',
      issuer: 'djong-auth',
      audience: 'api',
      subject: 'user-1',
      expiresIn: 300,
    });
    const verified256 = verifyJwt(token256, hmacSecret, {
      algorithms: ['HS256'],
      issuer: 'djong-auth',
      audience: 'api',
      subject: 'user-1',
    });
    assert.equal(verified256.header.alg, 'HS256');
    assert.equal(verified256.payload.role, 'admin');
    assert.equal(verified256.payload.sub, 'user-1');

    const token512 = signJwt({ scope: 'write' }, hmacSecret, { algorithm: 'HS512', expiresIn: 60 });
    const verified512 = verifyJwt(token512, hmacSecret, { algorithms: ['HS512'] });
    assert.equal(verified512.header.alg, 'HS512');
    assert.equal(verified512.payload.scope, 'write');
  });

  it('7. signs and verifies EdDSA (Ed25519) asymmetric tokens', () => {
    const { publicKey, privateKey } = generateEd25519KeyPair();
    const token = signJwt({ tenant: 'acme' }, privateKey, {
      algorithm: 'EdDSA',
      kid: 'ed-key-1',
      expiresIn: 600,
      jwtId: true,
    });
    const verified = verifyJwt(token, publicKey, { algorithms: ['EdDSA'] });
    assert.equal(verified.header.alg, 'EdDSA');
    assert.equal(verified.header.kid, 'ed-key-1');
    assert.equal(verified.payload.tenant, 'acme');
    assert.match(String(verified.payload.jti), /^[0-9a-f-]{36}$/);
  });

  it('8. enforces exp, nbf, clockToleranceSec, iss, and aud claims', () => {
    const baseNow = 1_700_000_000;
    const token = signJwt({ sub: 'u1' }, hmacSecret, {
      algorithm: 'HS256',
      now: baseNow,
      notBefore: 10,
      expiresIn: 60,
      issuer: 'auth.example',
      audience: ['web', 'mobile'],
    });

    assert.throws(
      () => verifyJwt(token, hmacSecret, { algorithms: ['HS256'], now: baseNow + 5 }),
      /not yet valid/
    );
    assert.doesNotThrow(() =>
      verifyJwt(token, hmacSecret, {
        algorithms: ['HS256'],
        now: baseNow + 5,
        clockToleranceSec: 5,
        issuer: 'auth.example',
        audience: 'mobile',
      })
    );
    assert.throws(
      () => verifyJwt(token, hmacSecret, { algorithms: ['HS256'], now: baseNow + 60 }),
      /expired/
    );
    assert.throws(
      () => verifyJwt(token, hmacSecret, { algorithms: ['HS256'], now: baseNow + 20, issuer: 'wrong' }),
      /issuer/
    );
    assert.throws(
      () => verifyJwt(token, hmacSecret, { algorithms: ['HS256'], now: baseNow + 20, audience: 'desktop' }),
      /audience/
    );
  });

  it('9. explicitly rejects alg: "none" attack tokens and unsigned tokens', () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({ sub: 'attacker', role: 'admin' })).toString('base64url');
    const noneToken = `${header}.${payload}.`;

    assert.throws(
      () => verifyJwt(noneToken, hmacSecret, { algorithms: ['HS256'] }),
      /none/i
    );
    assert.throws(
      () => signJwt({ sub: 'x' }, hmacSecret, { algorithm: /** @type {any} */ ('none') }),
      TypeError
    );
    assert.throws(
      () => verifyJwt(noneToken, hmacSecret, { algorithms: /** @type {any} */ (['none']) }),
      TypeError
    );
  });

  it('10. prevents algorithm confusion attacks (Ed25519 public key used as HS256 secret)', () => {
    const { publicKey, privateKey } = generateEd25519KeyPair();
    const edToken = signJwt({ sub: 'alice' }, privateKey, { algorithm: 'EdDSA', expiresIn: 60 });

    assert.throws(
      () => verifyJwt(edToken, publicKey, { algorithms: ['HS256'] }),
      /not in the allowed algorithms list/
    );
    assert.throws(
      () => signJwt({ sub: 'alice' }, publicKey, { algorithm: 'HS256' }),
      /Asymmetric PEM key/
    );
  });

  it('11. rejects tampered payloads and wrong verification keys', () => {
    const token = signJwt({ role: 'user' }, hmacSecret, { algorithm: 'HS256', expiresIn: 60 });
    const [h, , s] = token.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ role: 'admin' })).toString('base64url');
    const tampered = `${h}.${tamperedPayload}.${s}`;

    assert.throws(
      () => verifyJwt(tampered, hmacSecret, { algorithms: ['HS256'] }),
      /Invalid JWT signature/
    );
    assert.throws(
      () => verifyJwt(token, 'wrong-secret', { algorithms: ['HS256'] }),
      /Invalid JWT signature/
    );
  });

  it('12. enforces RevocationStore jti revocation, TTL expiry, and bounded capacity', () => {
    const store = new RevocationStore({ maxEntries: 2, defaultTtlSec: 120 });
    const now = 1_700_000_000;
    const token = signJwt({ sub: 'u1' }, hmacSecret, {
      algorithm: 'HS256',
      jwtId: 'jti-1',
      expiresIn: 600,
      now,
    });

    assert.doesNotThrow(() =>
      verifyJwt(token, hmacSecret, { algorithms: ['HS256'], now, revocationStore: store })
    );

    store.revoke('jti-1', 60, now);
    assert.equal(store.isRevoked('jti-1', now + 10), true);
    assert.throws(
      () => verifyJwt(token, hmacSecret, { algorithms: ['HS256'], now: now + 10, revocationStore: store }),
      /revoked/
    );

    assert.equal(store.isRevoked('jti-1', now + 61), false);

    store.revoke('a', 100, now);
    store.revoke('b', 100, now);
    store.revoke('c', 100, now);
    assert.equal(store.size, 2);
    assert.equal(store.isRevoked('a', now), false);
    assert.equal(store.isRevoked('c', now), true);
  });

  it('13. requires explicit algorithms allowlist in verifyJwt', () => {
    const token = signJwt({ sub: 'u1' }, hmacSecret, { algorithm: 'HS256' });
    assert.throws(() => verifyJwt(token, hmacSecret, /** @type {any} */ ({})), TypeError);
    assert.throws(() => verifyJwt(token, hmacSecret, { algorithms: [] }), TypeError);
  });
});

describe('TOTP 2FA (RFC 6238) and backup codes', () => {
  it('14. generates valid Base32 TOTP secrets', () => {
    const secret = generateTotpSecret(20);
    assert.match(secret, /^[A-Z2-7]{32}$/);
    assert.notEqual(secret, generateTotpSecret(20));
  });

  it('15. matches RFC 6238 SHA-1 test vector (8 digits)', () => {
    // RFC 6238 ASCII secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    assert.equal(generateTotp(rfcSecret, { timestamp: 59 * 1000, digits: 8, period: 30 }), '94287082');
    assert.equal(generateTotp(rfcSecret, { timestamp: 1111111109 * 1000, digits: 8, period: 30 }), '07081804');
  });

  it('16. builds strictly encoded otpauth:// URIs and rejects control characters', () => {
    const secret = generateTotpSecret();
    const uri = totpUri({
      secret,
      account: 'alice+test@example.com',
      issuer: 'Djong Auth',
      digits: 6,
      period: 30,
    });
    assert.ok(uri.startsWith('otpauth://totp/Djong%20Auth:alice%2Btest%40example.com?'));
    assert.ok(uri.includes(`secret=${secret}`));
    assert.ok(uri.includes('issuer=Djong+Auth') || uri.includes('issuer=Djong%20Auth'));

    assert.throws(() => totpUri({ secret, account: 'bad\nuser', issuer: 'App' }), RangeError);
    assert.throws(() => totpUri({ secret, account: 'user', issuer: 'Bad:Issuer' }), RangeError);
  });

  it('17. verifies TOTP codes across symmetric time-step window and rejects out-of-window codes', () => {
    const secret = generateTotpSecret();
    const t0 = 1_700_000_000_000;
    const prevCode = generateTotp(secret, { timestamp: t0 - 30_000 });
    const currCode = generateTotp(secret, { timestamp: t0 });
    const nextCode = generateTotp(secret, { timestamp: t0 + 30_000 });
    const farCode = generateTotp(secret, { timestamp: t0 + 90_000 });

    assert.equal(verifyTotp(secret, prevCode, { timestamp: t0, window: 1 }), true);
    assert.equal(verifyTotp(secret, currCode, { timestamp: t0, window: 1 }), true);
    assert.equal(verifyTotp(secret, nextCode, { timestamp: t0, window: 1 }), true);
    assert.equal(verifyTotp(secret, farCode, { timestamp: t0, window: 1 }), false);
    assert.equal(verifyTotp(secret, '00000', { timestamp: t0, window: 1 }), false);
    assert.equal(verifyTotp(secret, 'abcdef', { timestamp: t0, window: 1 }), false);
  });

  it('18. generates, hashes, verifies, and supports single-use consumption of backup codes', () => {
    const codes = generateBackupCodes(8);
    assert.equal(codes.length, 8);
    for (const c of codes) {
      assert.match(c, /^[A-Z2-7]{4}-[A-Z2-7]{4}$/);
    }

    const hashes = codes.map((c) => hashBackupCode(c));
    const res = verifyBackupCode(codes[3].toLowerCase().replace('-', ' '), hashes);
    assert.deepEqual(res, { valid: true, index: 3 });

    // Consume used backup code
    hashes.splice(res.index, 1);
    assert.deepEqual(verifyBackupCode(codes[3], hashes), { valid: false, index: -1 });
    assert.deepEqual(verifyBackupCode('AAAA-BBBB', hashes), { valid: false, index: -1 });
  });
});

describe('OAuth 2.0 PKCE and CSRF tokens', () => {
  it('19. generates RFC 7636 PKCE S256 verifier and challenge and verifies them', () => {
    const pkce = generatePkce();
    assert.equal(pkce.method, 'S256');
    assert.ok(pkce.verifier.length >= 43 && pkce.verifier.length <= 128);
    const expectedChallenge = createHash('sha256').update(pkce.verifier, 'ascii').digest('base64url');
    assert.equal(pkce.challenge, expectedChallenge);
    assert.equal(verifyPkce(pkce.verifier, pkce.challenge), true);
    assert.equal(verifyPkce('x'.repeat(43), pkce.challenge), false);
  });

  it('20. generates and verifies HMAC-SHA256 CSRF tokens bound to sessionId', () => {
    const secret = 'csrf-server-secret';
    const token = generateCsrfToken(secret, 'sess-123');
    assert.equal(verifyCsrfToken(token, secret, 'sess-123'), true);
    assert.equal(verifyCsrfToken(token, secret, 'sess-999'), false);
    assert.equal(verifyCsrfToken(token, 'wrong-secret', 'sess-123'), false);
    assert.equal(verifyCsrfToken('invalid-token', secret, 'sess-123'), false);
  });
});

describe('LoginLockout (brute-force protection)', () => {
  it('21. locks out an account after maxAttempts failures and clears after lockoutMs', () => {
    const lockout = new LoginLockout({ maxAttempts: 3, windowMs: 60_000, lockoutMs: 120_000 });
    const t0 = 1_700_000_000_000;

    const s1 = lockout.recordFailure('user@example.com', t0);
    assert.equal(s1.locked, false);
    assert.equal(s1.remainingAttempts, 2);

    const s2 = lockout.recordFailure('user@example.com', t0 + 1000);
    assert.equal(s2.locked, false);
    assert.equal(s2.remainingAttempts, 1);

    const s3 = lockout.recordFailure('user@example.com', t0 + 2000);
    assert.equal(s3.locked, true);
    assert.equal(s3.remainingAttempts, 0);
    assert.equal(s3.retryAfterMs, 120_000);
    assert.equal(lockout.isLocked('user@example.com', t0 + 50_000), true);
    assert.equal(lockout.isLocked('user@example.com', t0 + 122_000), false);
  });

  it('22. resets lockout state on successful login and enforces bounded maxKeys cap', () => {
    const lockout = new LoginLockout({ maxAttempts: 2, windowMs: 60_000, lockoutMs: 60_000, maxKeys: 2 });
    const t0 = 1_700_000_000_000;

    lockout.recordFailure('k1', t0);
    lockout.recordFailure('k1', t0 + 10);
    assert.equal(lockout.isLocked('k1', t0 + 20), true);

    lockout.reset('k1');
    assert.equal(lockout.isLocked('k1', t0 + 20), false);

    lockout.recordFailure('a', t0);
    lockout.recordFailure('b', t0 + 1);
    lockout.recordFailure('c', t0 + 2);
    assert.equal(lockout.size, 2);
    assert.equal(lockout.getStatus('a', t0 + 3).attempts, 0);
    assert.equal(lockout.getStatus('c', t0 + 3).attempts, 1);
  });

  it('23. resets failure count when attempts fall outside windowMs', () => {
    const lockout = new LoginLockout({ maxAttempts: 2, windowMs: 10_000, lockoutMs: 30_000 });
    const t0 = 1_700_000_000_000;

    lockout.recordFailure('ip:1.2.3.4', t0);
    const afterWindow = lockout.recordFailure('ip:1.2.3.4', t0 + 15_000);
    assert.equal(afterWindow.locked, false);
    assert.equal(afterWindow.attempts, 1);
  });
});
