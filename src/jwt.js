import {
  KeyObject,
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  timingSafeEqual,
  verify,
} from 'node:crypto';

const HMAC_ALGORITHMS = Object.freeze({
  HS256: 'sha256',
  HS384: 'sha384',
  HS512: 'sha512',
});

const SUPPORTED_ALGORITHMS = Object.freeze(new Set(['HS256', 'HS384', 'HS512', 'EdDSA']));
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const PEM_HEADER_RE = /^\s*-----BEGIN [A-Z0-9 ]+-----/;

/**
 * Checks whether a value is a plain JSON-serializable object.
 *
 * @param {unknown} value - Value to inspect.
 * @returns {boolean} True if value is a non-null, non-array object.
 */
function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Encodes a JSON value to a Base64URL string.
 *
 * @param {object} obj - Plain object to encode.
 * @returns {string} Base64URL-encoded JSON string.
 */
function encodeJsonSegment(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

/**
 * Decodes and parses a Base64URL JSON JWT segment strictly.
 *
 * @param {string} segment - Base64URL segment string.
 * @param {string} label - Segment label for error messages.
 * @returns {Record<string, unknown>} Parsed JSON object.
 * @throws {Error} When segment encoding or JSON structure is invalid.
 */
function decodeJsonSegment(segment, label) {
  if (!segment || !BASE64URL_RE.test(segment)) {
    throw new Error(`Invalid JWT ${label} encoding`);
  }
  let parsed;
  try {
    parsed = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    throw new Error(`Invalid JWT ${label} JSON`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`JWT ${label} must be a JSON object`);
  }
  return parsed;
}

/**
 * Validates that a key is a valid symmetric secret for HMAC signing/verification.
 * Rejects asymmetric keys and PEM-formatted keys to prevent algorithm confusion attacks.
 *
 * @param {string | Buffer | Uint8Array | KeyObject} secret - Symmetric secret material.
 * @returns {string | Buffer | Uint8Array | KeyObject} Validated secret.
 * @throws {TypeError} When key material is empty or an asymmetric key.
 */
function assertHmacSecret(secret) {
  if (secret instanceof KeyObject) {
    if (secret.type !== 'secret') {
      throw new TypeError('HMAC algorithms require a symmetric secret, not an asymmetric KeyObject');
    }
    return secret;
  }
  if (typeof secret === 'string') {
    if (secret.length === 0) {
      throw new TypeError('HMAC secret must not be empty');
    }
    if (PEM_HEADER_RE.test(secret)) {
      throw new TypeError('Asymmetric PEM key cannot be used with HMAC algorithms');
    }
    return secret;
  }
  if (Buffer.isBuffer(secret) || secret instanceof Uint8Array) {
    if (secret.byteLength === 0) {
      throw new TypeError('HMAC secret must not be empty');
    }
    const textPreview = Buffer.from(secret.buffer, secret.byteOffset, Math.min(secret.byteLength, 64)).toString('utf8');
    if (PEM_HEADER_RE.test(textPreview)) {
      throw new TypeError('Asymmetric PEM key cannot be used with HMAC algorithms');
    }
    return secret;
  }
  throw new TypeError('HMAC secret must be a string, Buffer, Uint8Array, or secret KeyObject');
}

/**
 * Resolves and validates an Ed25519 private key for EdDSA signing.
 *
 * @param {string | Buffer | KeyObject} key - Ed25519 private key in PEM or KeyObject form.
 * @returns {KeyObject} Validated Ed25519 private KeyObject.
 * @throws {TypeError} When key is not a valid Ed25519 private key.
 */
function resolveEd25519PrivateKey(key) {
  let keyObj;
  try {
    keyObj = key instanceof KeyObject ? key : createPrivateKey(key);
  } catch {
    throw new TypeError('EdDSA signing requires a valid Ed25519 private key');
  }
  if (keyObj.type !== 'private' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('EdDSA signing requires an Ed25519 private key');
  }
  return keyObj;
}

/**
 * Resolves and validates an Ed25519 public key (or extracts it from an Ed25519 private key) for EdDSA verification.
 *
 * @param {string | Buffer | KeyObject} key - Ed25519 public or private key in PEM or KeyObject form.
 * @returns {KeyObject} Validated Ed25519 public KeyObject.
 * @throws {TypeError} When key is not a valid Ed25519 key.
 */
function resolveEd25519PublicKey(key) {
  let keyObj;
  try {
    if (key instanceof KeyObject) {
      keyObj = key.type === 'private' ? createPublicKey(key) : key;
    } else {
      keyObj = createPublicKey(key);
    }
  } catch {
    throw new TypeError('EdDSA verification requires a valid Ed25519 public key');
  }
  if (keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('EdDSA verification requires an Ed25519 key');
  }
  return keyObj;
}

/**
 * Generates an Ed25519 key pair in PEM format (SPKI public key and PKCS#8 private key).
 *
 * @returns {{ publicKey: string, privateKey: string }} Generated PEM-encoded Ed25519 key pair.
 */
export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

/**
 * Signs a JSON Web Token (JWT) using HS256, HS384, HS512, or EdDSA (Ed25519).
 *
 * @param {Record<string, unknown>} payload - JWT claims payload object.
 * @param {string | Buffer | Uint8Array | KeyObject} secretOrKey - Symmetric secret (HS*) or Ed25519 private key (EdDSA).
 * @param {object} [opts] - Signing options.
 * @param {'HS256' | 'HS384' | 'HS512' | 'EdDSA'} [opts.algorithm='HS256'] - Signing algorithm.
 * @param {number} [opts.expiresIn] - Expiration offset in seconds from `now`.
 * @param {number} [opts.notBefore] - Not-before offset in seconds from `now`.
 * @param {string} [opts.issuer] - Issuer (`iss`) claim.
 * @param {string | string[]} [opts.audience] - Audience (`aud`) claim.
 * @param {string} [opts.subject] - Subject (`sub`) claim.
 * @param {boolean | string} [opts.jwtId] - Set `true` to auto-generate a UUID `jti` claim, or pass an explicit string.
 * @param {string} [opts.kid] - Key ID (`kid`) header field.
 * @param {Record<string, unknown>} [opts.header] - Additional JWT header fields.
 * @param {number} [opts.now] - Current Unix timestamp in seconds (defaults to `Math.floor(Date.now() / 1000)`).
 * @returns {string} Compact serialized JWT string (`header.payload.signature`).
 */
export function signJwt(payload, secretOrKey, opts = {}) {
  if (!isPlainObject(payload)) {
    throw new TypeError('JWT payload must be a plain object');
  }

  const algorithm = opts.algorithm ?? 'HS256';
  if (typeof algorithm !== 'string' || algorithm.toLowerCase() === 'none' || !SUPPORTED_ALGORITHMS.has(algorithm)) {
    throw new TypeError(`Unsupported JWT algorithm: ${String(algorithm)}`);
  }

  const nowSec = opts.now ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(nowSec)) {
    throw new TypeError('now must be a finite number');
  }

  /** @type {Record<string, unknown>} */
  const header = {
    ...(isPlainObject(opts.header) ? opts.header : {}),
    alg: algorithm,
    typ: 'JWT',
  };
  if (opts.kid !== undefined) {
    header.kid = opts.kid;
  }

  /** @type {Record<string, unknown>} */
  const claims = { ...payload };
  if (claims.iat === undefined) {
    claims.iat = nowSec;
  }
  if (opts.expiresIn !== undefined) {
    if (typeof opts.expiresIn !== 'number' || !Number.isFinite(opts.expiresIn) || opts.expiresIn <= 0) {
      throw new RangeError('expiresIn must be a positive finite number of seconds');
    }
    claims.exp = nowSec + opts.expiresIn;
  }
  if (opts.notBefore !== undefined) {
    if (typeof opts.notBefore !== 'number' || !Number.isFinite(opts.notBefore)) {
      throw new RangeError('notBefore must be a finite number of seconds');
    }
    claims.nbf = nowSec + opts.notBefore;
  }
  if (opts.issuer !== undefined) {
    claims.iss = opts.issuer;
  }
  if (opts.audience !== undefined) {
    claims.aud = opts.audience;
  }
  if (opts.subject !== undefined) {
    claims.sub = opts.subject;
  }
  if (opts.jwtId === true) {
    claims.jti = randomUUID();
  } else if (typeof opts.jwtId === 'string' && opts.jwtId.length > 0) {
    claims.jti = opts.jwtId;
  } else if (opts.jwtId !== undefined && opts.jwtId !== false) {
    throw new TypeError('jwtId must be a boolean or non-empty string');
  }

  const encodedHeader = encodeJsonSegment(header);
  const encodedPayload = encodeJsonSegment(claims);
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  let signature;
  if (algorithm === 'EdDSA') {
    const privateKey = resolveEd25519PrivateKey(secretOrKey);
    signature = sign(null, Buffer.from(signingInput, 'utf8'), privateKey);
  } else {
    const secret = assertHmacSecret(secretOrKey);
    signature = createHmac(HMAC_ALGORITHMS[algorithm], secret).update(signingInput, 'utf8').digest();
  }

  return `${signingInput}.${signature.toString('base64url')}`;
}

/**
 * Verifies a JWT signature and registered claims with strict algorithm pinning.
 *
 * Explicitly rejects `alg: "none"`, enforces the required `algorithms` allowlist,
 * prevents HMAC/asymmetric key confusion, and optionally checks a `RevocationStore`.
 *
 * @param {string} token - Compact serialized JWT string.
 * @param {string | Buffer | Uint8Array | KeyObject} secretOrKey - Symmetric secret (HS*) or Ed25519 public key (EdDSA).
 * @param {object} opts - Verification options.
 * @param {Array<'HS256' | 'HS384' | 'HS512' | 'EdDSA'>} opts.algorithms - Required non-empty allowlist of accepted algorithms.
 * @param {string | string[]} [opts.issuer] - Expected `iss` claim value or list of allowed issuers.
 * @param {string | string[]} [opts.audience] - Expected `aud` claim value or list of allowed audiences.
 * @param {string} [opts.subject] - Expected `sub` claim value.
 * @param {number} [opts.clockToleranceSec=0] - Allowed clock skew in seconds for `exp` and `nbf`.
 * @param {boolean} [opts.ignoreExpiration=false] - Skip `exp` validation when true.
 * @param {number} [opts.now] - Current Unix timestamp in seconds (defaults to `Math.floor(Date.now() / 1000)`).
 * @param {RevocationStore} [opts.revocationStore] - Optional revocation store to check `jti` against.
 * @returns {{ header: Record<string, unknown>, payload: Record<string, unknown> }} Verified header and payload.
 * @throws {Error} When token structure, algorithm, signature, claims, or revocation check fails.
 */
export function verifyJwt(token, secretOrKey, opts) {
  if (typeof token !== 'string' || token.length === 0) {
    throw new TypeError('JWT token must be a non-empty string');
  }
  if (!isPlainObject(opts) || !Array.isArray(opts.algorithms) || opts.algorithms.length === 0) {
    throw new TypeError('opts.algorithms must be a non-empty allowlist of supported algorithms');
  }

  const allowed = new Set();
  for (const alg of opts.algorithms) {
    if (typeof alg !== 'string' || alg.toLowerCase() === 'none' || !SUPPORTED_ALGORITHMS.has(alg)) {
      throw new TypeError(`Unsupported or disallowed algorithm in allowlist: ${String(alg)}`);
    }
    allowed.add(alg);
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid JWT compact serialization');
  }

  const [encodedHeader, encodedPayload, encodedSig] = parts;
  const header = decodeJsonSegment(encodedHeader, 'header');

  if (typeof header.alg !== 'string') {
    throw new Error('JWT header is missing alg');
  }
  if (header.alg.toLowerCase() === 'none') {
    throw new Error('JWT algorithm "none" is forbidden');
  }
  if (!allowed.has(header.alg)) {
    throw new Error(`JWT algorithm "${header.alg}" is not in the allowed algorithms list`);
  }

  if (!encodedSig || !BASE64URL_RE.test(encodedSig)) {
    throw new Error('Invalid JWT signature encoding');
  }

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const sigBuf = Buffer.from(encodedSig, 'base64url');

  if (header.alg === 'EdDSA') {
    const publicKey = resolveEd25519PublicKey(secretOrKey);
    const valid = verify(null, Buffer.from(signingInput, 'utf8'), publicKey, sigBuf);
    if (!valid) {
      throw new Error('Invalid JWT signature');
    }
  } else {
    const secret = assertHmacSecret(secretOrKey);
    const expected = createHmac(HMAC_ALGORITHMS[header.alg], secret).update(signingInput, 'utf8').digest();
    if (sigBuf.length !== expected.length || !timingSafeEqual(sigBuf, expected)) {
      throw new Error('Invalid JWT signature');
    }
  }

  const payload = decodeJsonSegment(encodedPayload, 'payload');

  const nowSec = opts.now ?? Math.floor(Date.now() / 1000);
  const clockToleranceSec = opts.clockToleranceSec ?? 0;
  if (typeof clockToleranceSec !== 'number' || !Number.isFinite(clockToleranceSec) || clockToleranceSec < 0) {
    throw new RangeError('clockToleranceSec must be a non-negative finite number');
  }

  if (!opts.ignoreExpiration && payload.exp !== undefined) {
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
      throw new Error('JWT exp claim must be a finite number');
    }
    if (nowSec - clockToleranceSec >= payload.exp) {
      throw new Error('JWT has expired');
    }
  }

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      throw new Error('JWT nbf claim must be a finite number');
    }
    if (nowSec + clockToleranceSec < payload.nbf) {
      throw new Error('JWT is not yet valid');
    }
  }

  if (opts.issuer !== undefined) {
    const allowedIssuers = Array.isArray(opts.issuer) ? opts.issuer : [opts.issuer];
    if (typeof payload.iss !== 'string' || !allowedIssuers.includes(payload.iss)) {
      throw new Error('JWT issuer mismatch');
    }
  }

  if (opts.audience !== undefined) {
    const expectedAudiences = Array.isArray(opts.audience) ? opts.audience : [opts.audience];
    const tokenAudiences = Array.isArray(payload.aud)
      ? payload.aud
      : typeof payload.aud === 'string'
        ? [payload.aud]
        : [];
    const matched = tokenAudiences.some((aud) => typeof aud === 'string' && expectedAudiences.includes(aud));
    if (!matched) {
      throw new Error('JWT audience mismatch');
    }
  }

  if (opts.subject !== undefined) {
    if (payload.sub !== opts.subject) {
      throw new Error('JWT subject mismatch');
    }
  }

  if (opts.revocationStore) {
    if (typeof payload.jti === 'string' && opts.revocationStore.isRevoked(payload.jti, nowSec)) {
      throw new Error('JWT has been revoked');
    }
  }

  return { header, payload };
}

/**
 * Bounded in-memory store for revoked JWT IDs (`jti`) with TTL-based auto-pruning.
 */
export class RevocationStore {
  /** @type {Map<string, number>} */
  #entries = new Map();
  /** @type {number} */
  #maxEntries;
  /** @type {number} */
  #defaultTtlSec;

  /**
   * Creates a new bounded RevocationStore.
   *
   * @param {object} [opts] - Store configuration options.
   * @param {number} [opts.maxEntries=10000] - Maximum number of entries retained in memory.
   * @param {number} [opts.defaultTtlSec=3600] - Default revocation TTL in seconds.
   */
  constructor(opts = {}) {
    const maxEntries = opts.maxEntries ?? 10000;
    const defaultTtlSec = opts.defaultTtlSec ?? 3600;
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError('maxEntries must be a positive integer');
    }
    if (typeof defaultTtlSec !== 'number' || !Number.isFinite(defaultTtlSec) || defaultTtlSec <= 0) {
      throw new RangeError('defaultTtlSec must be a positive finite number');
    }
    this.#maxEntries = maxEntries;
    this.#defaultTtlSec = defaultTtlSec;
  }

  /**
   * Records a JWT ID (`jti`) as revoked for the given TTL.
   *
   * @param {string} jti - JWT ID to revoke.
   * @param {number} [ttlSec] - Seconds until the revocation entry expires.
   * @param {number} [nowSec] - Current Unix timestamp in seconds.
   */
  revoke(jti, ttlSec = this.#defaultTtlSec, nowSec = Math.floor(Date.now() / 1000)) {
    if (typeof jti !== 'string' || jti.length === 0) {
      throw new TypeError('jti must be a non-empty string');
    }
    if (typeof ttlSec !== 'number' || !Number.isFinite(ttlSec) || ttlSec <= 0) {
      throw new RangeError('ttlSec must be a positive finite number');
    }

    if (this.#entries.size >= this.#maxEntries && !this.#entries.has(jti)) {
      this.prune(nowSec);
      while (this.#entries.size >= this.#maxEntries) {
        const oldestKey = this.#entries.keys().next().value;
        if (oldestKey === undefined) {
          break;
        }
        this.#entries.delete(oldestKey);
      }
    }

    this.#entries.delete(jti);
    this.#entries.set(jti, nowSec + ttlSec);
  }

  /**
   * Checks whether a JWT ID (`jti`) is currently revoked.
   *
   * @param {string} jti - JWT ID to look up.
   * @param {number} [nowSec] - Current Unix timestamp in seconds.
   * @returns {boolean} True if the token ID is actively revoked.
   */
  isRevoked(jti, nowSec = Math.floor(Date.now() / 1000)) {
    if (typeof jti !== 'string' || jti.length === 0) {
      return false;
    }
    const expiresAt = this.#entries.get(jti);
    if (expiresAt === undefined) {
      return false;
    }
    if (nowSec >= expiresAt) {
      this.#entries.delete(jti);
      return false;
    }
    return true;
  }

  /**
   * Removes all expired revocation entries.
   *
   * @param {number} [nowSec] - Current Unix timestamp in seconds.
   * @returns {number} Number of expired entries removed.
   */
  prune(nowSec = Math.floor(Date.now() / 1000)) {
    let removed = 0;
    for (const [jti, expiresAt] of this.#entries) {
      if (nowSec >= expiresAt) {
        this.#entries.delete(jti);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Removes all entries from the revocation store.
   */
  clear() {
    this.#entries.clear();
  }

  /**
   * Returns the current number of stored revocation entries.
   *
   * @returns {number} Active entry count.
   */
  get size() {
    return this.#entries.size;
  }
}
