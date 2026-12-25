import type { KeyObject } from 'node:crypto';

/** Options for scrypt password hashing. */
export interface HashPasswordOptions {
  /** CPU/memory cost parameter (power of 2, 1024..1048576). Default: 16384. */
  N?: number;
  /** Block size parameter (1..64). Default: 8. */
  r?: number;
  /** Parallelization parameter (1..16). Default: 1. */
  p?: number;
  /** Derived key length in bytes (16..128). Default: 64. */
  keyLength?: number;
  /** Random salt length in bytes (16..64). Default: 16. */
  saltBytes?: number;
  /** Maximum allowed password UTF-8 byte length. Default: 1024. */
  maxPasswordLength?: number;
  /** Optional OpenSSL scrypt maxmem override in bytes. */
  maxmem?: number;
}

/** Options for scrypt password verification. */
export interface VerifyPasswordOptions {
  /** Maximum allowed password UTF-8 byte length. Default: 1024. */
  maxPasswordLength?: number;
  /** Optional OpenSSL scrypt maxmem override in bytes. */
  maxmem?: number;
}

/** Target options for checking whether a password hash needs rehashing. */
export interface NeedsRehashOptions {
  /** Target CPU/memory cost parameter. Default: 16384. */
  N?: number;
  /** Target block size parameter. Default: 8. */
  r?: number;
  /** Target parallelization parameter. Default: 1. */
  p?: number;
  /** Target derived key length in bytes. Default: 64. */
  keyLength?: number;
}

/** Supported JWT signing and verification algorithms. */
export type JwtAlgorithm = 'HS256' | 'HS384' | 'HS512' | 'EdDSA';

/** PEM-encoded Ed25519 key pair. */
export interface Ed25519KeyPair {
  /** SPKI PEM-encoded Ed25519 public key. */
  publicKey: string;
  /** PKCS#8 PEM-encoded Ed25519 private key. */
  privateKey: string;
}

/** Options for signing a JWT. */
export interface SignJwtOptions {
  /** Signing algorithm. Default: `'HS256'`. */
  algorithm?: JwtAlgorithm;
  /** Expiration offset in seconds from `now`. */
  expiresIn?: number;
  /** Not-before offset in seconds from `now`. */
  notBefore?: number;
  /** Issuer (`iss`) claim. */
  issuer?: string;
  /** Audience (`aud`) claim. */
  audience?: string | string[];
  /** Subject (`sub`) claim. */
  subject?: string;
  /** Set `true` to auto-generate a UUID `jti`, or provide an explicit string. */
  jwtId?: boolean | string;
  /** Key ID (`kid`) header field. */
  kid?: string;
  /** Additional JWT header fields. */
  header?: Record<string, unknown>;
  /** Current Unix timestamp in seconds. */
  now?: number;
}

/** Options for verifying a JWT. */
export interface VerifyJwtOptions {
  /** Required non-empty allowlist of accepted JWT algorithms. */
  algorithms: JwtAlgorithm[];
  /** Expected `iss` claim value or list of allowed issuers. */
  issuer?: string | string[];
  /** Expected `aud` claim value or list of allowed audiences. */
  audience?: string | string[];
  /** Expected `sub` claim value. */
  subject?: string;
  /** Allowed clock skew in seconds for `exp` and `nbf`. Default: 0. */
  clockToleranceSec?: number;
  /** Skip `exp` validation when true. Default: false. */
  ignoreExpiration?: boolean;
  /** Current Unix timestamp in seconds. */
  now?: number;
  /** Optional revocation store to check `jti` against. */
  revocationStore?: RevocationStore;
}

/** Result of a successful JWT verification. */
export interface VerifiedJwt<TPayload extends Record<string, unknown> = Record<string, unknown>> {
  header: Record<string, unknown>;
  payload: TPayload;
}

/** Options for RevocationStore. */
export interface RevocationStoreOptions {
  /** Maximum number of entries retained in memory. Default: 10000. */
  maxEntries?: number;
  /** Default revocation TTL in seconds. Default: 3600. */
  defaultTtlSec?: number;
}

/** Parameters for generating an `otpauth://totp/...` URI. */
export interface TotpUriOptions {
  /** Base32-encoded TOTP secret. */
  secret: string;
  /** Account identifier (e.g., email address). */
  account: string;
  /** Service or application issuer name. */
  issuer?: string;
  /** Number of OTP digits (6 or 8). Default: 6. */
  digits?: 6 | 8;
  /** Time step period in seconds. Default: 30. */
  period?: number;
}

/** Options for generating a TOTP code. */
export interface GenerateTotpOptions {
  /** Unix timestamp in milliseconds. Default: `Date.now()`. */
  timestamp?: number;
  /** Time step period in seconds. Default: 30. */
  period?: number;
  /** Number of OTP digits (6 or 8). Default: 6. */
  digits?: 6 | 8;
}

/** Options for verifying a TOTP code. */
export interface VerifyTotpOptions extends GenerateTotpOptions {
  /** Allowed time-step drift on either side (`-window..+window`). Default: 1. */
  window?: number;
}

/** Result of verifying a single-use backup code. */
export interface VerifyBackupCodeResult {
  /** True if the code matched one of the stored hashes. */
  valid: boolean;
  /** Zero-based index of the matched hash, or `-1` when invalid. */
  index: number;
}

/** OAuth 2.0 PKCE S256 verifier and challenge pair. */
export interface PkcePair {
  verifier: string;
  challenge: string;
  method: 'S256';
}

/** Options for LoginLockout. */
export interface LoginLockoutOptions {
  /** Failed attempts allowed before triggering lockout. Default: 5. */
  maxAttempts?: number;
  /** Failure counting window in milliseconds. Default: 900000 (15 min). */
  windowMs?: number;
  /** Lockout duration in milliseconds. Default: 900000 (15 min). */
  lockoutMs?: number;
  /** Maximum number of distinct keys retained in memory. Default: 10000. */
  maxKeys?: number;
}

/** Lockout status returned by LoginLockout methods. */
export interface LockoutStatus {
  locked: boolean;
  attempts: number;
  remainingAttempts: number;
  retryAfterMs: number;
}

/** Hashes a plaintext password using scrypt with a random salt. */
export function hashPassword(password: string, opts?: HashPasswordOptions): Promise<string>;

/** Verifies a plaintext password against an encoded scrypt hash string. */
export function verifyPassword(password: string, encoded: string, opts?: VerifyPasswordOptions): Promise<boolean>;

/** Determines whether an encoded scrypt hash should be rehashed to match target parameters. */
export function needsRehash(encoded: string, opts?: NeedsRehashOptions): boolean;

/** Generates an Ed25519 key pair in PEM format. */
export function generateEd25519KeyPair(): Ed25519KeyPair;

/** Signs a JWT using HS256, HS384, HS512, or EdDSA (Ed25519). */
export function signJwt(
  payload: Record<string, unknown>,
  secretOrKey: string | Buffer | Uint8Array | KeyObject,
  opts?: SignJwtOptions
): string;

/** Verifies a JWT signature and registered claims with strict algorithm pinning. */
export function verifyJwt<TPayload extends Record<string, unknown> = Record<string, unknown>>(
  token: string,
  secretOrKey: string | Buffer | Uint8Array | KeyObject,
  opts: VerifyJwtOptions
): VerifiedJwt<TPayload>;

/** Bounded in-memory store for revoked JWT IDs (`jti`) with TTL-based auto-pruning. */
export class RevocationStore {
  constructor(opts?: RevocationStoreOptions);
  revoke(jti: string, ttlSec?: number, nowSec?: number): void;
  isRevoked(jti: string, nowSec?: number): boolean;
  prune(nowSec?: number): number;
  clear(): void;
  readonly size: number;
}

/** Generates a cryptographically random Base32-encoded TOTP secret. */
export function generateTotpSecret(bytes?: number): string;

/** Builds an `otpauth://totp/...` provisioning URI. */
export function totpUri(opts: TotpUriOptions): string;

/** Generates an RFC 6238 TOTP code. */
export function generateTotp(secret: string, opts?: GenerateTotpOptions): string;

/** Verifies an RFC 6238 TOTP code within a symmetric time-step window. */
export function verifyTotp(secret: string, code: string, opts?: VerifyTotpOptions): boolean;

/** Generates single-use human-readable 2FA backup codes. */
export function generateBackupCodes(count?: number): string[];

/** Hashes a single-use backup code with a random salt and SHA-256. */
export function hashBackupCode(code: string): string;

/** Verifies a backup code against an array of stored backup code hashes. */
export function verifyBackupCode(code: string, hashes: string[]): VerifyBackupCodeResult;

/** Generates an RFC 7636 OAuth 2.0 PKCE code verifier and S256 code challenge. */
export function generatePkce(byteLength?: number): PkcePair;

/** Verifies an OAuth 2.0 PKCE verifier against a stored S256 challenge. */
export function verifyPkce(verifier: string, challenge: string): boolean;

/** Generates an HMAC-SHA256 signed CSRF token bound to a session ID. */
export function generateCsrfToken(secret: string | Buffer | Uint8Array, sessionId: string): string;

/** Verifies an HMAC-SHA256 signed CSRF token against the secret and session ID. */
export function verifyCsrfToken(token: string, secret: string | Buffer | Uint8Array, sessionId: string): boolean;

/** In-memory brute-force login lockout tracker with bounded key storage. */
export class LoginLockout {
  constructor(opts?: LoginLockoutOptions);
  recordFailure(key: string, now?: number): LockoutStatus;
  isLocked(key: string, now?: number): boolean;
  getStatus(key: string, now?: number): LockoutStatus;
  reset(key: string): void;
  prune(now?: number): number;
  clear(): void;
  readonly size: number;
}
