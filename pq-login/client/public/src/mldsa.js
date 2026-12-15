// Thin wrapper around the vendored ML-DSA-65 implementation (see public/vendor/VERSIONS.txt).
// The rest of the client never touches the library directly, so swapping it, or adding
// native WebCrypto ML-DSA when browsers ship it, happens in one place.
//
// The private key is never stored as such. We keep only a 32-byte seed: FIPS 204 defines
// key generation as a deterministic function of the seed, so the seed IS the private key,
// in a form that is 126x smaller than the 4032-byte expanded key.
import { ml_dsa65 } from '../vendor/noble-ml-dsa.js';
import { utf8 } from './protocol.js';

export const ALGORITHM = 'ML-DSA-65';
export const SEED_BYTES = 32;
export const PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;

export function generateSeed(c = globalThis.crypto) {
  return c.getRandomValues(new Uint8Array(SEED_BYTES));
}

/** Deterministically derive the key pair from a seed. Caller should zero `secretKey` after use. */
export function keypairFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== SEED_BYTES) {
    throw new TypeError(`seed must be ${SEED_BYTES} bytes`);
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { publicKey, secretKey };
}

/** Sign with a FIPS 204 context string (domain separation); must match the server's. */
export function sign(message, secretKey, context) {
  return ml_dsa65.sign(message, secretKey, { context: utf8(context) });
}

export function verify(signature, message, publicKey, context) {
  return ml_dsa65.verify(signature, message, publicKey, { context: utf8(context) });
}