import assert from 'node:assert/strict';
import test from 'node:test';

import { generateSeed, keypairFromSeed } from '../public/src/mldsa.js';
import { b64decode, b64encode } from '../public/src/protocol.js';
import {
  DEFAULT_ITERATIONS,
  MAX_ITERATIONS,
  MIN_ITERATIONS,
  VaultError,
  createVault,
  openVault,
  parseVault,
  serializeVault,
  validateRecord,
} from '../public/src/vault.js';

const ITER = MIN_ITERATIONS; // fastest value the vault accepts; keeps the suite quick
const PASS = 'correct horse battery staple';

async function makeVault(overrides = {}) {
  const seed = overrides.seed ?? generateSeed();
  const { publicKey } = keypairFromSeed(seed);
  const record = await createVault({ username: 'alice', seed, publicKey, passphrase: PASS, iterations: ITER, ...overrides });
  return { seed, publicKey, record };
}

test('a vault opens with the right passphrase and returns the original seed', async () => {
  const { seed, record } = await makeVault();
  assert.deepEqual(await openVault(record, PASS), seed);
});

test('the default key-derivation cost (600,000 iterations) is accepted end to end', async () => {
  assert.equal(DEFAULT_ITERATIONS, 600_000);
  const seed = generateSeed();
  const { publicKey } = keypairFromSeed(seed);
  const record = await createVault({ username: 'alice', seed, publicKey, passphrase: PASS });
  assert.equal(record.kdf.iterations, 600_000);
  assert.deepEqual(await openVault(record, PASS), seed);
});

test('a wrong passphrase fails with VaultError', async () => {
  const { record } = await makeVault();
  for (const wrong of ['', 'wrong passphrase 1', PASS + ' ', PASS.toUpperCase()]) {
    await assert.rejects(openVault(record, wrong), VaultError, JSON.stringify(wrong));
  }
});

test('the stored record never contains the seed in the clear', async () => {
  const { seed, record } = await makeVault();
  const text = serializeVault(record);
  assert.ok(!text.includes(b64encode(seed)));
  assert.ok(!text.includes(Buffer.from(seed).toString('hex')));
  assert.equal(b64decode(record.ciphertext).length, 32 + 16); // 32-byte seed + 16-byte GCM tag
});

test('every vault gets a fresh salt and IV, so identical inputs give different records', async () => {
  const seed = generateSeed();
  const a = await makeVault({ seed });
  const b = await makeVault({ seed });
  assert.notEqual(a.record.kdf.salt, b.record.kdf.salt);
  assert.notEqual(a.record.cipher.iv, b.record.cipher.iv);
  assert.notEqual(a.record.ciphertext, b.record.ciphertext);
});

test('the ciphertext is bound to the account: editing the username or public key breaks decryption', async () => {
  const { record } = await makeVault();
  await assert.rejects(openVault({ ...record, username: 'mallory' }, PASS), VaultError);
  const other = keypairFromSeed(generateSeed()).publicKey;
  await assert.rejects(openVault({ ...record, publicKey: b64encode(other) }, PASS), VaultError);
});

test('flipping any bit of the ciphertext, salt or IV is detected', async () => {
  const { record } = await makeVault();
  const flip = (b64, index) => {
    const bytes = b64decode(b64);
    bytes[index] ^= 1;
    return b64encode(bytes);
  };
  await assert.rejects(openVault({ ...record, ciphertext: flip(record.ciphertext, 0) }, PASS), VaultError);
  await assert.rejects(openVault({ ...record, ciphertext: flip(record.ciphertext, 47) }, PASS), VaultError); // the tag
  await assert.rejects(openVault({ ...record, cipher: { ...record.cipher, iv: flip(record.cipher.iv, 3) } }, PASS), VaultError);
  await assert.rejects(openVault({ ...record, kdf: { ...record.kdf, salt: flip(record.kdf.salt, 5) } }, PASS), VaultError);
});

test('records with a weakened or absurd iteration count are refused', async () => {
  const { record } = await makeVault();
  for (const iterations of [1, 1000, MIN_ITERATIONS - 1, MAX_ITERATIONS + 1, 2 ** 40, 1.5, '100000', null]) {
    await assert.rejects(
      openVault({ ...record, kdf: { ...record.kdf, iterations } }, PASS),
      VaultError,
      `iterations=${String(iterations)}`,
    );
  }
  await assert.rejects(makeVault({ iterations: 10 }), VaultError);
});

test('malformed records are rejected with a readable error', async () => {
  const { record } = await makeVault();
  const bad = [
    null,
    'text',
    {},
    { ...record, version: 2 },
    { ...record, algorithm: 'ML-DSA-44' },
    { ...record, username: '' },
    { ...record, kdf: { ...record.kdf, name: 'MD5' } },
    { ...record, cipher: { ...record.cipher, name: 'ROT13' } },
    { ...record, kdf: { ...record.kdf, salt: b64encode(new Uint8Array(8)) } },
    { ...record, cipher: { ...record.cipher, iv: b64encode(new Uint8Array(16)) } },
    { ...record, ciphertext: b64encode(new Uint8Array(40)) },
    { ...record, ciphertext: '###' },
    { ...record, publicKey: 5 },
  ];
  for (const candidate of bad) {
    assert.throws(() => validateRecord(candidate), (e) => e instanceof VaultError && /not a valid key file/.test(e.message));
  }
  assert.equal(validateRecord(record), record);
});

test('passphrases are Unicode-normalized, so composed and decomposed accents match', async () => {
  const composed = 'café au lait 2026!';
  const decomposed = 'café au lait 2026!';
  assert.notEqual(composed, decomposed);
  const { seed, record } = await makeVault({ passphrase: composed });
  assert.deepEqual(await openVault(record, decomposed), seed);
});

test('serialize and parse round-trip; non-JSON is refused', async () => {
  const { record } = await makeVault();
  assert.deepEqual(parseVault(serializeVault(record)), record);
  assert.throws(() => parseVault('not json'), /not JSON/);
  assert.throws(() => parseVault('{"version":1}'), VaultError);
});

test('seeds of the wrong size are refused at creation', async () => {
  const { publicKey } = keypairFromSeed(generateSeed());
  await assert.rejects(
    createVault({ username: 'alice', seed: new Uint8Array(16), publicKey, passphrase: PASS, iterations: ITER }),
    VaultError,
  );
});