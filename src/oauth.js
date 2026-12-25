import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

/**
 * Generates an RFC 7636 OAuth 2.0 PKCE code verifier and S256 code challenge.
 *
 * @param {number} [byteLength=32] - Entropy length in bytes (32..96, producing 43..128 Base64URL characters).
 * @returns {{ verifier: string, challenge: string, method: 'S256' }} PKCE pair with method `'S256'`.
 */
export function generatePkce(byteLength = 32) {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new RangeError('byteLength must be an integer between 32 and 96');
  }
  const verifier = randomBytes(byteLength).toString('base64url');
  const challenge = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  return { verifier, challenge, method: 'S256' };
}

/**
 * Verifies an OAuth 2.0 PKCE `verifier` against a previously issued S256 `challenge`.
 *
 * @param {string} verifier - Client-supplied PKCE code verifier.
 * @param {string} challenge - Stored S256 PKCE code challenge.
 * @returns {boolean} True if SHA-256(verifier) matches challenge in constant time.
 */
export function verifyPkce(verifier, challenge) {
  if (typeof verifier !== 'string' || verifier.length < 43 || verifier.length > 128) {
    return false;
  }
  if (typeof challenge !== 'string' || challenge.length === 0 || !BASE64URL_RE.test(challenge)) {
    return false;
  }
  const expected = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  const expectedBuf = Buffer.from(expected, 'ascii');
  const challengeBuf = Buffer.from(challenge, 'ascii');
  if (expectedBuf.length !== challengeBuf.length) {
    return false;
  }
  return timingSafeEqual(expectedBuf, challengeBuf);
}

/**
 * Validates CSRF HMAC secret and session identifier inputs.
 *
 * @param {string | Buffer | Uint8Array} secret - Server-side HMAC secret.
 * @param {string} sessionId - Session identifier bound to the token.
 * @throws {TypeError} When secret or sessionId is invalid or empty.
 */
function assertCsrfInputs(secret, sessionId) {
  const validSecret =
    (typeof secret === 'string' && secret.length > 0) ||
    ((Buffer.isBuffer(secret) || secret instanceof Uint8Array) && secret.byteLength > 0);
  if (!validSecret) {
    throw new TypeError('CSRF secret must be a non-empty string, Buffer, or Uint8Array');
  }
  if (typeof sessionId !== 'string' || sessionId.length === 0) {
    throw new TypeError('sessionId must be a non-empty string');
  }
}

/**
 * Generates an HMAC-SHA256 signed CSRF token bound to a specific session ID.
 *
 * Format: `<nonce-base64url>.<mac-base64url>`.
 *
 * @param {string | Buffer | Uint8Array} secret - Server-side HMAC secret.
 * @param {string} sessionId - Session identifier to bind the token to.
 * @returns {string} Signed CSRF token.
 */
export function generateCsrfToken(secret, sessionId) {
  assertCsrfInputs(secret, sessionId);
  const nonce = randomBytes(16).toString('base64url');
  const mac = createHmac('sha256', secret).update(`${sessionId}:${nonce}`, 'utf8').digest('base64url');
  return `${nonce}.${mac}`;
}

/**
 * Verifies an HMAC-SHA256 signed CSRF token against the secret and session ID in constant time.
 *
 * @param {string} token - Client-supplied CSRF token.
 * @param {string | Buffer | Uint8Array} secret - Server-side HMAC secret.
 * @param {string} sessionId - Expected session identifier.
 * @returns {boolean} True if the token signature is valid for the given session.
 */
export function verifyCsrfToken(token, secret, sessionId) {
  assertCsrfInputs(secret, sessionId);
  if (typeof token !== 'string' || token.length === 0) {
    return false;
  }
  const parts = token.split('.');
  if (parts.length !== 2) {
    return false;
  }
  const [nonce, mac] = parts;
  if (!nonce || !mac || !BASE64URL_RE.test(nonce) || !BASE64URL_RE.test(mac)) {
    return false;
  }

  const expected = createHmac('sha256', secret).update(`${sessionId}:${nonce}`, 'utf8').digest('base64url');
  const expectedBuf = Buffer.from(expected, 'ascii');
  const providedBuf = Buffer.from(mac, 'ascii');
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return timingSafeEqual(expectedBuf, providedBuf);
}
