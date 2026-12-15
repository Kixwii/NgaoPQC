// The user-level operations: create an account, sign in, back up and restore a key.
// Everything is passed in (api, store, crypto), so each flow is testable without a
// browser, and so the same code runs in the page and in the Node tests that talk to
// the real Python server.
import { generateSeed, keypairFromSeed, sign } from './mldsa.js';
import {
  ApiError,
  USERNAME_RE,
  b64decode,
  b64encode,
  buildLoginMessage,
  buildRegisterMessage,
  toHex,
} from './protocol.js';
import { DEFAULT_ITERATIONS, createVault, openVault, parseVault, serializeVault } from './vault.js';

export const MIN_PASSPHRASE_LENGTH = 12;
export const DEFAULT_CONTEXT = 'pq-login/v1';
export const EXPECTED_ALGORITHM = 'ML-DSA-65';

/** An error whose message is meant to be shown to the user as is. */
export class UserError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UserError';
  }
}

export function validateUsername(username) {
  if (!USERNAME_RE.test(username)) {
    throw new UserError('Usernames are 3 to 32 characters: letters, digits, underscore, dot or hyphen.');
  }
}

export function validatePassphrase(passphrase) {
  if (typeof passphrase !== 'string' || [...passphrase].length < MIN_PASSPHRASE_LENGTH) {
    throw new UserError(`Choose a passphrase of at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }
}

/**
 * Refuse to proceed if the server is not the one this client was built for.
 * `rpId` comes from the page's own hostname, never from the server: a look-alike site that
 * relays our challenges cannot get signatures that the real site would accept, because the
 * signed message contains the hostname the user is actually on.
 */
export function checkServerParams(params, { rpId, context }) {
  if (params?.algorithm !== EXPECTED_ALGORITHM) {
    throw new UserError(`This server uses ${String(params?.algorithm)}, but this client only supports ${EXPECTED_ALGORITHM}.`);
  }
  if (params.rp_id !== rpId) {
    throw new UserError(
      `The server is configured for "${params.rp_id}" but you are on "${rpId}". ` +
        'Open the site at its configured address (set PQ_RP_ID on the server to change it).',
    );
  }
  if (params.context !== context) {
    throw new UserError('The server uses a different signing context than this client.');
  }
}

/** A short, human-comparable digest of a public key: 16 hex characters in groups of four. */
export async function fingerprint(publicKey, c = globalThis.crypto) {
  const digest = new Uint8Array(await c.subtle.digest('SHA-256', publicKey));
  return toHex(digest.subarray(0, 8)).replace(/(.{4})(?=.)/g, '$1 ');
}

function translateRegisterError(error) {
  if (!(error instanceof ApiError)) return error;
  if (error.status === 409) return new UserError('That username is already taken.');
  if (error.status === 400) return new UserError(`The server rejected the registration: ${error.message}.`);
  return new UserError(`Registration failed (${error.message}).`);
}

export async function createAccount({
  api,
  store,
  rpId,
  context = DEFAULT_CONTEXT,
  username,
  passphrase,
  iterations = DEFAULT_ITERATIONS,
  crypto: c = globalThis.crypto,
}) {
  validateUsername(username);
  validatePassphrase(passphrase);
  checkServerParams(await api.params(), { rpId, context });
  if (await store.get(username)) {
    throw new UserError('This device already holds a key for that username. Sign in instead.');
  }

  const seed = generateSeed(c);
  try {
    const { publicKey, secretKey } = keypairFromSeed(seed);
    let signature;
    try {
      signature = sign(buildRegisterMessage({ rpId, username, publicKey }), secretKey, context);
    } finally {
      secretKey.fill(0);
    }
    // Encrypt before the network call so a slow key derivation never leaves an account without a stored key.
    const vault = await createVault({ username, seed, publicKey, passphrase, iterations, crypto: c });
    try {
      await api.register({ username, publicKey: b64encode(publicKey), signature: b64encode(signature) });
    } catch (error) {
      throw translateRegisterError(error);
    }
    let storageError = null;
    try {
      await store.put(vault);
    } catch (error) {
      storageError = error; // the account exists; the caller must make the user save the backup file now
    }
    return { vault, storageError, fingerprint: await fingerprint(publicKey, c) };
  } finally {
    seed.fill(0);
  }
}

export async function signIn({
  api,
  store,
  rpId,
  context = DEFAULT_CONTEXT,
  username,
  passphrase,
  crypto: c = globalThis.crypto,
}) {
  validateUsername(username);
  const record = await store.get(username);
  if (!record) {
    throw new UserError('This device has no key for that username. Restore your backup file to sign in here.');
  }
  // Decrypt first: a wrong passphrase must fail locally, without touching the server.
  let seed;
  try {
    seed = await openVault(record, passphrase, { crypto: c });
  } catch (error) {
    if (error?.name === 'VaultError') throw new UserError('Wrong passphrase, or the stored key is damaged.');
    throw error;
  }
  try {
    const { publicKey, secretKey } = keypairFromSeed(seed);
    try {
      if (b64encode(publicKey) !== record.publicKey) {
        throw new UserError('The stored key is damaged: it does not match its own public key.');
      }
      checkServerParams(await api.params(), { rpId, context });
      const { challenge } = await api.challenge(username);
      const challengeBytes = b64decode(challenge);
      if (challengeBytes.length !== 32) throw new UserError('The server sent a malformed challenge.');
      const signature = sign(buildLoginMessage({ rpId, username, challenge: challengeBytes }), secretKey, context);
      let result;
      try {
        result = await api.verify({ username, challenge, signature: b64encode(signature) });
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) {
          throw new UserError(
            'The server rejected the signature. The key on this device may belong to a different ' +
              'registration of this username, for example if the server was reset.',
          );
        }
        throw error;
      }
      return { token: result.token, expiresIn: result.expires_in, fingerprint: await fingerprint(publicKey, c) };
    } finally {
      secretKey.fill(0);
    }
  } finally {
    seed.fill(0);
  }
}

export function exportBackup(record) {
  return { filename: `pq-login-${record.username}.key.json`, text: serializeVault(record) };
}

/** Store a backup file's contents on this device. Refuses to overwrite an existing key unless told to. */
export async function importBackup({ store, text, overwrite = false }) {
  let record;
  try {
    record = parseVault(text);
  } catch (error) {
    throw new UserError(error.message[0].toUpperCase() + error.message.slice(1) + '.');
  }
  validateUsername(record.username);
  if (!overwrite && (await store.get(record.username))) {
    throw new UserError(`This device already holds a key for "${record.username}".`);
  }
  await store.put(record);
  return record;
}