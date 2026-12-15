// The flows, tested against a stub server that applies the same checks as the real one
// (including verifying signatures with the shared protocol code). The real Python server
// is exercised in tests/test_interop.py and in the browser test.
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  UserError,
  checkServerParams,
  createAccount,
  exportBackup,
  fingerprint,
  importBackup,
  signIn,
} from '../public/src/flows.js';
import { generateSeed, keypairFromSeed, verify } from '../public/src/mldsa.js';
import { ApiError, b64decode, b64encode, buildLoginMessage, buildRegisterMessage } from '../public/src/protocol.js';
import { MemoryStore } from '../public/src/storage.js';
import { createVault } from '../public/src/vault.js';

const RP = 'localhost';
const CONTEXT = 'pq-login/v1';
const PASS = 'correct horse battery staple';
const ITER = 100_000;

function stubServer({ params = {}, challengeBytes = 32, rejectVerify = false } = {}) {
  const users = new Map();
  const calls = [];
  const issued = new Set();
  return {
    users,
    calls,
    async params() {
      calls.push('params');
      return { algorithm: 'ML-DSA-65', rp_id: RP, context: CONTEXT, ...params };
    },
    async register({ username, publicKey, signature }) {
      calls.push('register');
      if (users.has(username)) throw new ApiError(409, 'username already taken');
      const message = buildRegisterMessage({ rpId: RP, username, publicKey: b64decode(publicKey) });
      if (!verify(b64decode(signature), message, b64decode(publicKey), CONTEXT)) {
        throw new ApiError(400, 'invalid proof of possession');
      }
      users.set(username, b64decode(publicKey));
      return { username };
    },
    async challenge() {
      calls.push('challenge');
      const challenge = crypto.getRandomValues(new Uint8Array(challengeBytes));
      issued.add(b64encode(challenge));
      return { challenge: b64encode(challenge), expires_in: 60 };
    },
    async verify({ username, challenge, signature }) {
      calls.push('verify');
      const publicKey = users.get(username);
      const message = buildLoginMessage({ rpId: RP, username, challenge: b64decode(challenge) });
      const fresh = issued.delete(challenge);
      if (rejectVerify || !fresh || !publicKey || !verify(b64decode(signature), message, publicKey, CONTEXT)) {
        throw new ApiError(401, 'authentication failed');
      }
      return { token: `token-for-${username}`, expires_in: 3600 };
    },
  };
}

const ctx = (api, store, extra = {}) => ({ api, store, rpId: RP, context: CONTEXT, iterations: ITER, ...extra });

test('create an account, then sign in with the passphrase', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  const created = await createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS });
  assert.equal(created.storageError, null);
  assert.match(created.fingerprint, /^[0-9a-f]{4}( [0-9a-f]{4}){3}$/);
  assert.deepEqual(await store.list(), ['alice']);
  assert.ok(api.users.has('alice'));

  const session = await signIn({ ...ctx(api, store), username: 'alice', passphrase: PASS });
  assert.equal(session.token, 'token-for-alice');
  assert.equal(session.fingerprint, created.fingerprint);
});

test('registration carries a valid proof of possession (the stub verifies it)', async () => {
  const api = stubServer();
  await createAccount({ ...ctx(api, new MemoryStore()), username: 'alice', passphrase: PASS });
  assert.deepEqual(api.calls, ['params', 'register']); // the stub would have thrown 400 on a bad proof
});

test('a wrong passphrase fails locally: the server is never contacted', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  await createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS });
  api.calls.length = 0;
  await assert.rejects(
    signIn({ ...ctx(api, store), username: 'alice', passphrase: 'not the passphrase!' }),
    (e) => e instanceof UserError && /Wrong passphrase/.test(e.message),
  );
  assert.deepEqual(api.calls, []);
});

test('signing in on a device without the key explains how to restore it', async () => {
  const api = stubServer();
  await assert.rejects(
    signIn({ ...ctx(api, new MemoryStore()), username: 'alice', passphrase: PASS }),
    (e) => e instanceof UserError && /Restore your backup/.test(e.message),
  );
  assert.deepEqual(api.calls, []);
});

test('invalid usernames and short passphrases are rejected before any network call', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  await assert.rejects(createAccount({ ...ctx(api, store), username: 'al', passphrase: PASS }), UserError);
  await assert.rejects(createAccount({ ...ctx(api, store), username: 'alice\n', passphrase: PASS }), UserError);
  await assert.rejects(createAccount({ ...ctx(api, store), username: 'alice', passphrase: 'short' }), UserError);
  await assert.rejects(signIn({ ...ctx(api, store), username: 'bad name', passphrase: PASS }), UserError);
  assert.deepEqual(api.calls, []);
});

test('a taken username surfaces as a friendly error and stores nothing locally', async () => {
  const api = stubServer();
  await createAccount({ ...ctx(api, new MemoryStore()), username: 'alice', passphrase: PASS });
  const second = new MemoryStore();
  await assert.rejects(
    createAccount({ ...ctx(api, second), username: 'alice', passphrase: PASS }),
    (e) => e instanceof UserError && /already taken/.test(e.message),
  );
  assert.deepEqual(await second.list(), []);
});

test('creating an account never overwrites a key already stored on this device', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  await createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS });
  const before = await store.get('alice');
  api.calls.length = 0;
  await assert.rejects(createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS }), UserError);
  assert.ok(!api.calls.includes('register'));
  assert.deepEqual(await store.get('alice'), before);
});

test('if local storage fails after registration, the vault is still returned so it can be saved as a file', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  store.put = async () => {
    throw new Error('quota exceeded');
  };
  const created = await createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS });
  assert.match(created.storageError.message, /quota/);
  assert.ok(api.users.has('alice'));
  // the returned vault is a complete, working key file
  const other = new MemoryStore();
  await importBackup({ store: other, text: exportBackup(created.vault).text });
  assert.equal((await signIn({ ...ctx(api, other), username: 'alice', passphrase: PASS })).token, 'token-for-alice');
});

test('a server configured for another site is refused (anti-phishing binding)', async () => {
  const api = stubServer({ params: { rp_id: 'bank.example' } });
  const store = new MemoryStore();
  await assert.rejects(
    createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS }),
    (e) => e instanceof UserError && /bank\.example/.test(e.message) && /localhost/.test(e.message),
  );
  assert.ok(!api.calls.includes('register'));
});

test('checkServerParams refuses another algorithm or context', () => {
  const good = { algorithm: 'ML-DSA-65', rp_id: RP, context: CONTEXT };
  assert.doesNotThrow(() => checkServerParams(good, { rpId: RP, context: CONTEXT }));
  assert.throws(() => checkServerParams({ ...good, algorithm: 'ML-DSA-44' }, { rpId: RP, context: CONTEXT }), UserError);
  assert.throws(() => checkServerParams({ ...good, context: 'evil/v1' }, { rpId: RP, context: CONTEXT }), UserError);
  assert.throws(() => checkServerParams(undefined, { rpId: RP, context: CONTEXT }), UserError);
});

test('the server rejecting a signature gives a useful explanation', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  await createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS });
  api.users.delete('alice'); // e.g. the server database was reset
  await assert.rejects(
    signIn({ ...ctx(api, store), username: 'alice', passphrase: PASS }),
    (e) => e instanceof UserError && /different registration/.test(e.message),
  );
});

test('a challenge of the wrong length is refused', async () => {
  const good = stubServer();
  const store = new MemoryStore();
  await createAccount({ ...ctx(good, store), username: 'alice', passphrase: PASS });
  const bad = stubServer({ challengeBytes: 16 });
  await assert.rejects(
    signIn({ ...ctx(bad, store), username: 'alice', passphrase: PASS }),
    (e) => e instanceof UserError && /malformed challenge/.test(e.message),
  );
  assert.ok(!bad.calls.includes('verify'));
});

test('a vault whose seed does not match its stated public key is refused before any signing', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  const seed = generateSeed();
  const wrongPublicKey = keypairFromSeed(generateSeed()).publicKey;
  // consistent encryption, inconsistent contents: only the public-key check can catch this
  await store.put(await createVault({ username: 'alice', seed, publicKey: wrongPublicKey, passphrase: PASS, iterations: ITER }));
  await assert.rejects(
    signIn({ ...ctx(api, store), username: 'alice', passphrase: PASS }),
    (e) => e instanceof UserError && /does not match/.test(e.message),
  );
  assert.ok(!api.calls.includes('challenge'));
});

test('backup and restore: a key file brings the account to a new device', async () => {
  const api = stubServer();
  const deviceA = new MemoryStore();
  const created = await createAccount({ ...ctx(api, deviceA), username: 'alice', passphrase: PASS });
  const { filename, text } = exportBackup(created.vault);
  assert.equal(filename, 'pq-login-alice.key.json');

  const deviceB = new MemoryStore();
  const restored = await importBackup({ store: deviceB, text });
  assert.equal(restored.username, 'alice');
  const session = await signIn({ ...ctx(api, deviceB), username: 'alice', passphrase: PASS });
  assert.equal(session.token, 'token-for-alice');
  assert.equal(session.fingerprint, created.fingerprint);
});

test('restoring refuses to overwrite an existing key unless asked, and rejects bad files', async () => {
  const api = stubServer();
  const store = new MemoryStore();
  const created = await createAccount({ ...ctx(api, store), username: 'alice', passphrase: PASS });
  const { text } = exportBackup(created.vault);
  await assert.rejects(importBackup({ store, text }), (e) => e instanceof UserError && /already holds/.test(e.message));
  await importBackup({ store, text, overwrite: true });

  const fresh = new MemoryStore();
  await assert.rejects(importBackup({ store: fresh, text: 'not json' }), UserError);
  await assert.rejects(importBackup({ store: fresh, text: '{"version":1}' }), UserError);
  const hostile = JSON.stringify({ ...created.vault, username: 'bad name!' });
  await assert.rejects(importBackup({ store: fresh, text: hostile }), UserError);
  assert.deepEqual(await fresh.list(), []);
});

test('the fingerprint is stable per public key and differs between keys', async () => {
  const a = keypairFromSeed(generateSeed()).publicKey;
  const b = keypairFromSeed(generateSeed()).publicKey;
  assert.equal(await fingerprint(a), await fingerprint(a));
  assert.notEqual(await fingerprint(a), await fingerprint(b));
});