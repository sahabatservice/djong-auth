/**
 * In-memory brute-force login lockout tracker with sliding failure window and bounded key storage.
 */
export class LoginLockout {
  /** @type {Map<string, { attempts: number, firstAttemptAt: number, lockedUntil: number }>} */
  #records = new Map();
  /** @type {number} */
  #maxAttempts;
  /** @type {number} */
  #windowMs;
  /** @type {number} */
  #lockoutMs;
  /** @type {number} */
  #maxKeys;

  /**
   * Creates a new LoginLockout instance.
   *
   * @param {object} [opts] - Lockout policy options.
   * @param {number} [opts.maxAttempts=5] - Failed attempts allowed before triggering lockout.
   * @param {number} [opts.windowMs=900000] - Failure counting window in milliseconds (default 15 minutes).
   * @param {number} [opts.lockoutMs=900000] - Lockout duration in milliseconds (default 15 minutes).
   * @param {number} [opts.maxKeys=10000] - Maximum number of distinct keys retained in memory.
   */
  constructor(opts = {}) {
    const maxAttempts = opts.maxAttempts ?? 5;
    const windowMs = opts.windowMs ?? 15 * 60 * 1000;
    const lockoutMs = opts.lockoutMs ?? 15 * 60 * 1000;
    const maxKeys = opts.maxKeys ?? 10000;

    if (!Number.isInteger(maxAttempts) || maxAttempts < 1) {
      throw new RangeError('maxAttempts must be a positive integer');
    }
    if (!Number.isInteger(windowMs) || windowMs < 1) {
      throw new RangeError('windowMs must be a positive integer');
    }
    if (!Number.isInteger(lockoutMs) || lockoutMs < 1) {
      throw new RangeError('lockoutMs must be a positive integer');
    }
    if (!Number.isInteger(maxKeys) || maxKeys < 1) {
      throw new RangeError('maxKeys must be a positive integer');
    }

    this.#maxAttempts = maxAttempts;
    this.#windowMs = windowMs;
    this.#lockoutMs = lockoutMs;
    this.#maxKeys = maxKeys;
  }

  /**
   * Validates that a lockout key is a non-empty string.
   *
   * @param {string} key - Identifier such as username, email, or IP address.
   * @throws {TypeError} When key is not a non-empty string.
   */
  #assertKey(key) {
    if (typeof key !== 'string' || key.length === 0) {
      throw new TypeError('lockout key must be a non-empty string');
    }
  }

  /**
   * Checks whether a record has fully expired (both lockout and attempt window).
   *
   * @param {{ attempts: number, firstAttemptAt: number, lockedUntil: number }} record - Stored entry.
   * @param {number} now - Current timestamp in milliseconds.
   * @returns {boolean} True if the entry can be evicted.
   */
  #isExpired(record, now) {
    if (record.lockedUntil > 0) {
      return now >= record.lockedUntil;
    }
    return now - record.firstAttemptAt >= this.#windowMs;
  }

  /**
   * Records a failed authentication attempt for `key` and returns the updated lockout status.
   *
   * @param {string} key - Account or client identifier.
   * @param {number} [now=Date.now()] - Current timestamp in milliseconds.
   * @returns {{ locked: boolean, attempts: number, remainingAttempts: number, retryAfterMs: number }} Updated lockout state.
   */
  recordFailure(key, now = Date.now()) {
    this.#assertKey(key);

    let record = this.#records.get(key);
    if (record && this.#isExpired(record, now)) {
      this.#records.delete(key);
      record = undefined;
    }

    if (record && record.lockedUntil > now) {
      return {
        locked: true,
        attempts: record.attempts,
        remainingAttempts: 0,
        retryAfterMs: record.lockedUntil - now,
      };
    }

    if (!record) {
      if (this.#records.size >= this.#maxKeys) {
        this.prune(now);
        while (this.#records.size >= this.#maxKeys) {
          const oldestKey = this.#records.keys().next().value;
          if (oldestKey === undefined) {
            break;
          }
          this.#records.delete(oldestKey);
        }
      }
      record = { attempts: 0, firstAttemptAt: now, lockedUntil: 0 };
    }

    record.attempts += 1;
    if (record.attempts >= this.#maxAttempts) {
      record.lockedUntil = now + this.#lockoutMs;
    }

    this.#records.delete(key);
    this.#records.set(key, record);

    const locked = record.lockedUntil > now;
    return {
      locked,
      attempts: record.attempts,
      remainingAttempts: Math.max(0, this.#maxAttempts - record.attempts),
      retryAfterMs: locked ? record.lockedUntil - now : 0,
    };
  }

  /**
   * Checks whether `key` is currently locked out.
   *
   * @param {string} key - Account or client identifier.
   * @param {number} [now=Date.now()] - Current timestamp in milliseconds.
   * @returns {boolean} True when the key is actively locked.
   */
  isLocked(key, now = Date.now()) {
    this.#assertKey(key);
    const record = this.#records.get(key);
    if (!record) {
      return false;
    }
    if (this.#isExpired(record, now)) {
      this.#records.delete(key);
      return false;
    }
    return record.lockedUntil > now;
  }

  /**
   * Returns the current lockout and attempt status for `key` without modifying attempt counts.
   *
   * @param {string} key - Account or client identifier.
   * @param {number} [now=Date.now()] - Current timestamp in milliseconds.
   * @returns {{ locked: boolean, attempts: number, remainingAttempts: number, retryAfterMs: number }} Current status.
   */
  getStatus(key, now = Date.now()) {
    this.#assertKey(key);
    const record = this.#records.get(key);
    if (!record || this.#isExpired(record, now)) {
      if (record) {
        this.#records.delete(key);
      }
      return {
        locked: false,
        attempts: 0,
        remainingAttempts: this.#maxAttempts,
        retryAfterMs: 0,
      };
    }

    const locked = record.lockedUntil > now;
    return {
      locked,
      attempts: record.attempts,
      remainingAttempts: Math.max(0, this.#maxAttempts - record.attempts),
      retryAfterMs: locked ? record.lockedUntil - now : 0,
    };
  }

  /**
   * Resets failure history and clears any active lockout for `key`.
   *
   * @param {string} key - Account or client identifier.
   */
  reset(key) {
    this.#assertKey(key);
    this.#records.delete(key);
  }

  /**
   * Removes all expired lockout and window records.
   *
   * @param {number} [now=Date.now()] - Current timestamp in milliseconds.
   * @returns {number} Number of expired records removed.
   */
  prune(now = Date.now()) {
    let removed = 0;
    for (const [key, record] of this.#records) {
      if (this.#isExpired(record, now)) {
        this.#records.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Clears all tracked keys.
   */
  clear() {
    this.#records.clear();
  }

  /**
   * Returns the number of currently tracked keys.
   *
   * @returns {number} Active key count.
   */
  get size() {
    return this.#records.size;
  }
}
