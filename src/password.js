import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';

const DEFAULT_N = 16384;
const DEFAULT_R = 8;
const DEFAULT_P = 1;
const DEFAULT_KEY_LENGTH = 64;
const DEFAULT_SALT_BYTES = 16;
const DEFAULT_MAX_PASSWORD_LENGTH = 1024;

const MIN_N = 1024;
const MAX_N = 1048576;
const MIN_R = 1;
const MAX_R = 64;
const MIN_P = 1;
const MAX_P = 16;
const MIN_KEY_LENGTH = 16;
const MAX_KEY_LENGTH = 128;
const MIN_SALT_BYTES = 16;
const MAX_SALT_BYTES = 64;

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/**
 * Checks whether a number is a power of two.
 *
 * @param {number} value - Positive integer to check.
 * @returns {boolean} True when value is a power of two.
 */
function isPowerOfTwo(value) {
  return Number.isInteger(value) && value > 0 && (value & (value - 1)) === 0;
}

/**
 * Validates scrypt cost and output parameters against safe bounds.
 *
 * @param {object} opts - Normalized scrypt parameters.
 * @param {number} opts.N - CPU/memory cost parameter (power of 2).
 * @param {number} opts.r - Block size parameter.
 * @param {number} opts.p - Parallelization parameter.
 * @param {number} opts.keyLength - Derived key length in bytes.
 * @param {number} opts.saltBytes - Salt length in bytes.
 * @param {number} opts.maxPasswordLength - Maximum password length in UTF-8 bytes.
 * @throws {RangeError} When any parameter is outside safe bounds.
 */
function validateParams({ N, r, p, keyLength, saltBytes, maxPasswordLength }) {
  if (!isPowerOfTwo(N) || N < MIN_N || N > MAX_N) {
    throw new RangeError(`scrypt N must be a power of 2 between ${MIN_N} and ${MAX_N}`);
  }
  if (!Number.isInteger(r) || r < MIN_R || r > MAX_R) {
    throw new RangeError(`scrypt r must be an integer between ${MIN_R} and ${MAX_R}`);
  }
  if (!Number.isInteger(p) || p < MIN_P || p > MAX_P) {
    throw new RangeError(`scrypt p must be an integer between ${MIN_P} and ${MAX_P}`);
  }
  if (!Number.isInteger(keyLength) || keyLength < MIN_KEY_LENGTH || keyLength > MAX_KEY_LENGTH) {
    throw new RangeError(`keyLength must be an integer between ${MIN_KEY_LENGTH} and ${MAX_KEY_LENGTH}`);
  }
  if (!Number.isInteger(saltBytes) || saltBytes < MIN_SALT_BYTES || saltBytes > MAX_SALT_BYTES) {
    throw new RangeError(`saltBytes must be an integer between ${MIN_SALT_BYTES} and ${MAX_SALT_BYTES}`);
  }
  if (!Number.isInteger(maxPasswordLength) || maxPasswordLength < 1) {
    throw new RangeError('maxPasswordLength must be a positive integer');
  }
}

/**
 * Validates a plaintext password against type and length bounds.
 *
 * @param {string} password - Plaintext password.
 * @param {number} maxPasswordLength - Maximum allowed UTF-8 byte length.
 * @throws {TypeError} When password is not a non-empty string.
 * @throws {RangeError} When password exceeds maxPasswordLength bytes.
 */
function validatePassword(password, maxPasswordLength) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new TypeError('password must be a non-empty string');
  }
  const byteLen = Buffer.byteLength(password, 'utf8');
  if (byteLen > maxPasswordLength) {
    throw new RangeError(`password exceeds maximum length of ${maxPasswordLength} bytes`);
  }
}

/**
 * Derives a key asynchronously using Node.js native crypto.scrypt.
 *
 * @param {string} password - Plaintext password.
 * @param {Buffer} salt - Random salt buffer.
 * @param {number} keyLength - Derived key length in bytes.
 * @param {object} options - Scrypt cost options.
 * @param {number} options.N - CPU/memory cost parameter.
 * @param {number} options.r - Block size parameter.
 * @param {number} options.p - Parallelization parameter.
 * @param {number} [options.maxmem] - Maximum memory in bytes.
 * @returns {Promise<Buffer>} Derived key buffer.
 */
function scryptAsync(password, salt, keyLength, options) {
  const maxmem = options.maxmem ?? Math.max(32 * 1024 * 1024, 128 * options.N * options.r * 2 + 1024 * 1024);
  return new Promise((resolve, reject) => {
    scrypt(password, salt, keyLength, { N: options.N, r: options.r, p: options.p, maxmem }, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      resolve(derivedKey);
    });
  });
}

/**
 * Parses an encoded PHC-style scrypt hash string.
 *
 * @param {string} encoded - Encoded hash string (`$scrypt$N=...,r=...,p=...$<salt>$<hash>`).
 * @returns {{ N: number, r: number, p: number, salt: Buffer, hash: Buffer } | null} Parsed parts or null if malformed.
 */
function parseEncodedHash(encoded) {
  if (typeof encoded !== 'string') {
    return null;
  }
  const parts = encoded.split('$');
  if (parts.length !== 5 || parts[0] !== '' || parts[1] !== 'scrypt') {
    return null;
  }

  const paramSegments = parts[2].split(',');
  if (paramSegments.length !== 3) {
    return null;
  }

  /** @type {Record<string, number>} */
  const params = {};
  for (const segment of paramSegments) {
    const eqIndex = segment.indexOf('=');
    if (eqIndex <= 0) {
      return null;
    }
    const key = segment.slice(0, eqIndex);
    const rawVal = segment.slice(eqIndex + 1);
    if (!/^\d+$/.test(rawVal)) {
      return null;
    }
    params[key] = Number(rawVal);
  }

  const { N, r, p } = params;
  if (
    !isPowerOfTwo(N) || N < MIN_N || N > MAX_N ||
    !Number.isInteger(r) || r < MIN_R || r > MAX_R ||
    !Number.isInteger(p) || p < MIN_P || p > MAX_P
  ) {
    return null;
  }

  const saltB64 = parts[3];
  const hashB64 = parts[4];
  if (!BASE64URL_RE.test(saltB64) || !BASE64URL_RE.test(hashB64)) {
    return null;
  }

  const salt = Buffer.from(saltB64, 'base64url');
  const hash = Buffer.from(hashB64, 'base64url');
  if (
    salt.length < MIN_SALT_BYTES || salt.length > MAX_SALT_BYTES ||
    hash.length < MIN_KEY_LENGTH || hash.length > MAX_KEY_LENGTH
  ) {
    return null;
  }

  return { N, r, p, salt, hash };
}

/**
 * Hashes a plaintext password using scrypt with a cryptographically random salt.
 *
 * Output format: `$scrypt$N=<N>,r=<r>,p=<p>$<salt-base64url>$<hash-base64url>`.
 *
 * @param {string} password - Plaintext password to hash.
 * @param {object} [opts] - Optional hashing parameters.
 * @param {number} [opts.N=16384] - Scrypt CPU/memory cost (power of 2, 1024..1048576).
 * @param {number} [opts.r=8] - Scrypt block size (1..64).
 * @param {number} [opts.p=1] - Scrypt parallelization factor (1..16).
 * @param {number} [opts.keyLength=64] - Derived key length in bytes (16..128).
 * @param {number} [opts.saltBytes=16] - Random salt length in bytes (16..64).
 * @param {number} [opts.maxPasswordLength=1024] - Maximum allowed password UTF-8 byte length.
 * @param {number} [opts.maxmem] - Optional OpenSSL scrypt maxmem override in bytes.
 * @returns {Promise<string>} Encoded scrypt password hash string.
 */
export async function hashPassword(password, opts = {}) {
  const N = opts.N ?? DEFAULT_N;
  const r = opts.r ?? DEFAULT_R;
  const p = opts.p ?? DEFAULT_P;
  const keyLength = opts.keyLength ?? DEFAULT_KEY_LENGTH;
  const saltBytes = opts.saltBytes ?? DEFAULT_SALT_BYTES;
  const maxPasswordLength = opts.maxPasswordLength ?? DEFAULT_MAX_PASSWORD_LENGTH;

  validateParams({ N, r, p, keyLength, saltBytes, maxPasswordLength });
  validatePassword(password, maxPasswordLength);

  const salt = randomBytes(saltBytes);
  const derived = await scryptAsync(password, salt, keyLength, { N, r, p, maxmem: opts.maxmem });

  return `$scrypt$N=${N},r=${r},p=${p}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

/**
 * Verifies a plaintext password against an encoded scrypt hash string using constant-time comparison.
 *
 * @param {string} password - Plaintext password candidate.
 * @param {string} encoded - Encoded scrypt hash produced by `hashPassword`.
 * @param {object} [opts] - Optional verification bounds.
 * @param {number} [opts.maxPasswordLength=1024] - Maximum allowed password UTF-8 byte length.
 * @param {number} [opts.maxmem] - Optional OpenSSL scrypt maxmem override in bytes.
 * @returns {Promise<boolean>} True if the password matches the encoded hash.
 */
export async function verifyPassword(password, encoded, opts = {}) {
  const maxPasswordLength = opts.maxPasswordLength ?? DEFAULT_MAX_PASSWORD_LENGTH;
  if (!Number.isInteger(maxPasswordLength) || maxPasswordLength < 1) {
    throw new RangeError('maxPasswordLength must be a positive integer');
  }
  validatePassword(password, maxPasswordLength);

  const parsed = parseEncodedHash(encoded);
  if (!parsed) {
    return false;
  }

  const derived = await scryptAsync(password, parsed.salt, parsed.hash.length, {
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    maxmem: opts.maxmem,
  });

  if (derived.length !== parsed.hash.length) {
    return false;
  }
  return timingSafeEqual(derived, parsed.hash);
}

/**
 * Determines whether an encoded scrypt hash should be rehashed to match target parameters.
 *
 * Returns true if the encoded string is malformed or if any of `N`, `r`, `p`, or `keyLength`
 * differ from the target options.
 *
 * @param {string} encoded - Encoded scrypt hash string.
 * @param {object} [opts] - Target hashing parameters.
 * @param {number} [opts.N=16384] - Target CPU/memory cost.
 * @param {number} [opts.r=8] - Target block size.
 * @param {number} [opts.p=1] - Target parallelization factor.
 * @param {number} [opts.keyLength=64] - Target derived key length in bytes.
 * @returns {boolean} True when the hash should be recomputed.
 */
export function needsRehash(encoded, opts = {}) {
  const parsed = parseEncodedHash(encoded);
  if (!parsed) {
    return true;
  }

  const targetN = opts.N ?? DEFAULT_N;
  const targetR = opts.r ?? DEFAULT_R;
  const targetP = opts.p ?? DEFAULT_P;
  const targetKeyLength = opts.keyLength ?? DEFAULT_KEY_LENGTH;

  return (
    parsed.N !== targetN ||
    parsed.r !== targetR ||
    parsed.p !== targetP ||
    parsed.hash.length !== targetKeyLength
  );
}
