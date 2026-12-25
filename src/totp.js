import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/**
 * Encodes a byte buffer into an unpadded RFC 4648 Base32 string.
 *
 * @param {Buffer} buffer - Raw byte buffer.
 * @returns {string} Uppercase Base32 string without padding.
 */
function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < buffer.length; i += 1) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

/**
 * Decodes an RFC 4648 Base32 string into a Buffer.
 *
 * @param {string} input - Base32-encoded string.
 * @returns {Buffer} Decoded byte buffer.
 * @throws {TypeError} When input is not a valid Base32 string.
 */
function base32Decode(input) {
  if (typeof input !== 'string') {
    throw new TypeError('TOTP secret must be a Base32 string');
  }
  const cleaned = input.replace(/[\s=-]+/g, '').toUpperCase();
  if (cleaned.length === 0) {
    throw new TypeError('TOTP secret must not be empty');
  }

  let bits = 0;
  let value = 0;
  const bytes = [];

  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new TypeError(`Invalid Base32 character: ${cleaned[i]}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

/**
 * Generates a cryptographically random Base32-encoded TOTP secret.
 *
 * @param {number} [bytes=20] - Number of random bytes (10..64, default 20 = 160 bits per RFC 4226/6238).
 * @returns {string} Uppercase RFC 4648 Base32 secret.
 */
export function generateTotpSecret(bytes = 20) {
  if (!Number.isInteger(bytes) || bytes < 10 || bytes > 64) {
    throw new RangeError('bytes must be an integer between 10 and 64');
  }
  return base32Encode(randomBytes(bytes));
}

/**
 * Builds an `otpauth://totp/...` provisioning URI compatible with authenticator apps.
 *
 * Enforces strict URL encoding and rejects control characters.
 *
 * @param {object} opts - Provisioning URI parameters.
 * @param {string} opts.secret - Base32-encoded TOTP secret.
 * @param {string} opts.account - User account identifier (e.g., email address).
 * @param {string} [opts.issuer] - Service or application issuer name.
 * @param {number} [opts.digits=6] - Number of OTP digits (6 or 8).
 * @param {number} [opts.period=30] - Time step period in seconds.
 * @returns {string} Encoded `otpauth://totp/...` URI.
 */
export function totpUri({ secret, account, issuer, digits = 6, period = 30 }) {
  base32Decode(secret);
  const normalizedSecret = secret.replace(/[\s=-]+/g, '').toUpperCase();

  if (typeof account !== 'string' || account.length === 0) {
    throw new TypeError('account must be a non-empty string');
  }
  if (CONTROL_CHAR_RE.test(account)) {
    throw new RangeError('account must not contain control characters');
  }

  if (issuer !== undefined) {
    if (typeof issuer !== 'string' || issuer.length === 0) {
      throw new TypeError('issuer must be a non-empty string when provided');
    }
    if (CONTROL_CHAR_RE.test(issuer)) {
      throw new RangeError('issuer must not contain control characters');
    }
    if (issuer.includes(':')) {
      throw new RangeError('issuer must not contain ":"');
    }
  }

  if (digits !== 6 && digits !== 8) {
    throw new RangeError('digits must be 6 or 8');
  }
  if (!Number.isInteger(period) || period < 1) {
    throw new RangeError('period must be a positive integer');
  }

  const label = issuer
    ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`
    : encodeURIComponent(account);

  const params = new URLSearchParams();
  params.set('secret', normalizedSecret);
  if (issuer) {
    params.set('issuer', issuer);
  }
  params.set('algorithm', 'SHA1');
  params.set('digits', String(digits));
  params.set('period', String(period));

  return `otpauth://totp/${label}?${params.toString()}`;
}

/**
 * Generates an RFC 6238 TOTP code for a given Base32 secret and timestamp.
 *
 * @param {string} secret - Base32-encoded TOTP secret.
 * @param {object} [opts] - TOTP generation options.
 * @param {number} [opts.timestamp=Date.now()] - Unix timestamp in milliseconds.
 * @param {number} [opts.period=30] - Time step period in seconds.
 * @param {number} [opts.digits=6] - Number of OTP digits (6 or 8).
 * @returns {string} Zero-padded numeric TOTP code.
 */
export function generateTotp(secret, opts = {}) {
  const timestamp = opts.timestamp ?? Date.now();
  const period = opts.period ?? 30;
  const digits = opts.digits ?? 6;

  if (typeof timestamp !== 'number' || !Number.isFinite(timestamp) || timestamp < 0) {
    throw new RangeError('timestamp must be a non-negative finite number');
  }
  if (!Number.isInteger(period) || period < 1) {
    throw new RangeError('period must be a positive integer');
  }
  if (digits !== 6 && digits !== 8) {
    throw new RangeError('digits must be 6 or 8');
  }

  const key = base32Decode(secret);
  const counter = BigInt(Math.floor(timestamp / 1000 / period));
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter, 0);

  const digest = createHmac('sha1', key).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const otp = binary % 10 ** digits;
  return String(otp).padStart(digits, '0');
}

/**
 * Verifies an RFC 6238 TOTP code within a symmetric time-step window using constant-time comparison.
 *
 * @param {string} secret - Base32-encoded TOTP secret.
 * @param {string} code - User-supplied numeric TOTP code.
 * @param {object} [opts] - Verification options.
 * @param {number} [opts.window=1] - Allowed time-step drift on either side (`-window..+window`).
 * @param {number} [opts.timestamp=Date.now()] - Unix timestamp in milliseconds.
 * @param {number} [opts.period=30] - Time step period in seconds.
 * @param {number} [opts.digits=6] - Expected number of OTP digits (6 or 8).
 * @returns {boolean} True if the code matches any step in the allowed window.
 */
export function verifyTotp(secret, code, opts = {}) {
  const window = opts.window ?? 1;
  const timestamp = opts.timestamp ?? Date.now();
  const period = opts.period ?? 30;
  const digits = opts.digits ?? 6;

  if (!Number.isInteger(window) || window < 0 || window > 10) {
    throw new RangeError('window must be an integer between 0 and 10');
  }
  if (digits !== 6 && digits !== 8) {
    throw new RangeError('digits must be 6 or 8');
  }
  if (typeof code !== 'string' || code.length !== digits || !/^\d+$/.test(code)) {
    return false;
  }

  const candidateBuf = Buffer.from(code, 'ascii');
  let matched = false;

  for (let delta = -window; delta <= window; delta += 1) {
    const stepTimestamp = timestamp + delta * period * 1000;
    if (stepTimestamp < 0) {
      continue;
    }
    const expected = generateTotp(secret, { timestamp: stepTimestamp, period, digits });
    const expectedBuf = Buffer.from(expected, 'ascii');
    if (expectedBuf.length === candidateBuf.length && timingSafeEqual(expectedBuf, candidateBuf)) {
      matched = true;
    }
  }

  return matched;
}

/**
 * Normalizes a backup code by stripping hyphens and whitespace and converting to uppercase.
 *
 * @param {string} code - Raw backup code.
 * @returns {string} Normalized backup code.
 */
function normalizeBackupCode(code) {
  return code.replace(/[\s-]+/g, '').toUpperCase();
}

/**
 * Generates single-use human-readable 2FA backup codes (`XXXX-XXXX` Base32, 40 bits of entropy each).
 *
 * @param {number} [count=8] - Number of backup codes to generate (1..50).
 * @returns {string[]} Array of formatted backup codes.
 */
export function generateBackupCodes(count = 8) {
  if (!Number.isInteger(count) || count < 1 || count > 50) {
    throw new RangeError('count must be an integer between 1 and 50');
  }
  const codes = [];
  for (let i = 0; i < count; i += 1) {
    const raw = base32Encode(randomBytes(5));
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
  }
  return codes;
}

/**
 * Hashes a single-use backup code with a random 16-byte salt and SHA-256.
 *
 * Output format: `$sha256$<salt-base64url>$<hash-base64url>`.
 *
 * @param {string} code - Backup code to hash.
 * @returns {string} Salted encoded hash string suitable for persistent storage.
 */
export function hashBackupCode(code) {
  if (typeof code !== 'string') {
    throw new TypeError('backup code must be a non-empty string');
  }
  const normalized = normalizeBackupCode(code);
  if (normalized.length === 0) {
    throw new TypeError('backup code must not be empty');
  }
  const salt = randomBytes(16);
  const digest = createHash('sha256').update(salt).update(':').update(normalized, 'utf8').digest();
  return `$sha256$${salt.toString('base64url')}$${digest.toString('base64url')}`;
}

/**
 * Verifies a user-supplied backup code against an array of stored backup code hashes.
 *
 * Returns the matched index so the caller can remove the consumed single-use hash.
 *
 * @param {string} code - Backup code candidate.
 * @param {string[]} hashes - Array of encoded hashes produced by `hashBackupCode`.
 * @returns {{ valid: boolean, index: number }} Verification result with matched index (`-1` when invalid).
 */
export function verifyBackupCode(code, hashes) {
  if (typeof code !== 'string' || !Array.isArray(hashes)) {
    return { valid: false, index: -1 };
  }
  const normalized = normalizeBackupCode(code);
  if (normalized.length === 0) {
    return { valid: false, index: -1 };
  }

  let matchedIndex = -1;
  for (let i = 0; i < hashes.length; i += 1) {
    const entry = hashes[i];
    if (typeof entry !== 'string') {
      continue;
    }
    const parts = entry.split('$');
    if (parts.length !== 4 || parts[0] !== '' || parts[1] !== 'sha256') {
      continue;
    }
    if (!BASE64URL_RE.test(parts[2]) || !BASE64URL_RE.test(parts[3])) {
      continue;
    }
    const salt = Buffer.from(parts[2], 'base64url');
    const storedHash = Buffer.from(parts[3], 'base64url');
    const computed = createHash('sha256').update(salt).update(':').update(normalized, 'utf8').digest();
    if (computed.length === storedHash.length && timingSafeEqual(computed, storedHash) && matchedIndex === -1) {
      matchedIndex = i;
    }
  }

  return { valid: matchedIndex !== -1, index: matchedIndex };
}
