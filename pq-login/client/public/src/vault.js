// The vault: the 32-byte private-key seed, encrypted with a passphrase, as a JSON record.
//
//   passphrase --PBKDF2-HMAC-SHA256 (600,000 iterations, random salt)--> AES-256 key
//   seed --AES-256-GCM (random IV, associated data below)--> ciphertext
//
// The same record is what gets stored on this device and what the user downloads as a
// backup, so a backup file is useless without the passphrase.
//
// The associated data binds the ciphertext to the account it belongs to: a record whose
// username or public key has been edited fails to decrypt instead of silently signing as
// someone else. The browser's own storage is not a safe place for secrets (any script on
// the origin can read it), which is why the seed is only ever stored encrypted.
import { ALGORITHM, SEED_BYTES } from './mldsa.js';
import { b64decode, b64encode, utf8 } from './protocol.js';

export const VAULT_VERSION = 1;
export const DEFAULT_ITERATIONS = 600_000; // OWASP guidance (2023) for PBKDF2-HMAC-SHA256
export const MIN_ITERATIONS = 100_000; // refuse records that were weakened or tampered with
export const MAX_ITERATIONS = 10_000_000; // refuse records that would freeze the tab
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export class VaultError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VaultError';
  }
}

function associatedData({ version, algorithm, username, publicKey }) {
  return utf8(`pq-login-vault|v${version}|${algorithm}|${username}|${publicKey}`);
}

async function deriveKey(passphrase, salt, iterations, c) {
  // NFKC so the same passphrase typed on different keyboards/OSes (composed vs decomposed accents) matches.
  const material = await c.subtle.importKey('raw', utf8(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return c.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false, // the derived key can be used but never read out
    ['encrypt', 'decrypt'],
  );
}

function checkIterations(iterations) {
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new VaultError(`iteration count must be between ${MIN_ITERATIONS} and ${MAX_ITERATIONS}`);
  }
}

export async function createVault({
  username,
  seed,
  publicKey,
  passphrase,
  iterations = DEFAULT_ITERATIONS,
  crypto: c = globalThis.crypto,
}) {
  checkIterations(iterations);
  if (!(seed instanceof Uint8Array) || seed.length !== SEED_BYTES) throw new VaultError('seed must be 32 bytes');
  const salt = c.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = c.getRandomValues(new Uint8Array(IV_BYTES));
  const record = {
    version: VAULT_VERSION,
    algorithm: ALGORITHM,
    username,
    publicKey: b64encode(publicKey),
    kdf: { name: 'PBKDF2-SHA-256', iterations, salt: b64encode(salt) },
    cipher: { name: 'AES-256-GCM', iv: b64encode(iv) },
  };
  const key = await deriveKey(passphrase, salt, iterations, c);
  const ciphertext = await c.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: associatedData(record) }, key, seed);
  return { ...record, ciphertext: b64encode(new Uint8Array(ciphertext)) };
}

/** Throws VaultError unless `record` is a well-formed vault we know how to open. Returns the record. */
export function validateRecord(record) {
  const fail = (why) => {
    throw new VaultError(`not a valid key file: ${why}`);
  };
  if (record === null || typeof record !== 'object') fail('expected an object');
  if (record.version !== VAULT_VERSION) fail(`unsupported version ${String(record.version)}`);
  if (record.algorithm !== ALGORITHM) fail(`unsupported algorithm ${String(record.algorithm)}`);
  if (typeof record.username !== 'string' || record.username.length === 0) fail('missing username');
  if (record.kdf?.name !== 'PBKDF2-SHA-256') fail('unsupported key derivation');
  if (record.cipher?.name !== 'AES-256-GCM') fail('unsupported cipher');
  try {
    checkIterations(record.kdf.iterations);
    if (b64decode(record.kdf.salt).length !== SALT_BYTES) fail('bad salt');
    if (b64decode(record.cipher.iv).length !== IV_BYTES) fail('bad IV');
    if (b64decode(record.ciphertext).length !== SEED_BYTES + TAG_BYTES) fail('bad ciphertext length');
    if (typeof record.publicKey !== 'string') fail('missing public key');
    b64decode(record.publicKey);
  } catch (error) {
    if (error instanceof VaultError) throw error;
    fail(error.message);
  }
  return record;
}

/** Decrypt the seed. Wrong passphrase and tampering are indistinguishable by design. */
export async function openVault(record, passphrase, { crypto: c = globalThis.crypto } = {}) {
  validateRecord(record);
  const key = await deriveKey(passphrase, b64decode(record.kdf.salt), record.kdf.iterations, c);
  try {
    const plain = await c.subtle.decrypt(
      { name: 'AES-GCM', iv: b64decode(record.cipher.iv), additionalData: associatedData(record) },
      key,
      b64decode(record.ciphertext),
    );
    return new Uint8Array(plain);
  } catch {
    throw new VaultError('wrong passphrase, or the stored key is damaged');
  }
}

export function serializeVault(record) {
  return `${JSON.stringify(record, null, 2)}\n`;
}

export function parseVault(text) {
  let record;
  try {
    record = JSON.parse(text);
  } catch {
    throw new VaultError('not a valid key file: not JSON');
  }
  return validateRecord(record);
}