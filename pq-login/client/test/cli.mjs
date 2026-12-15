// Command-line wrapper around the client's real code, used by tests/test_interop.py to check it
// against the real Python server. Not part of the served page.
//
//   node cli.mjs messages          JSON on stdin -> the two signed messages, as hex
//   node cli.mjs flow <baseUrl> [username]
//                                  runs register, sign in, wrong passphrase, backup/restore and
//                                  sign out against a live server, and prints a JSON report
import { readFileSync } from 'node:fs';

import { createAccount, exportBackup, importBackup, signIn } from '../public/src/flows.js';
import { ApiClient, buildLoginMessage, buildRegisterMessage, fromHex, toHex } from '../public/src/protocol.js';
import { MemoryStore } from '../public/src/storage.js';

const [command, ...args] = process.argv.slice(2);
const PASSPHRASE = 'correct horse battery staple';
const ITERATIONS = 100_000; // the vault's minimum; the default cost is covered by the unit tests

async function messages() {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const challenge = fromHex(input.challenge_hex);
  const publicKey = fromHex(input.public_key_hex);
  console.log(
    JSON.stringify({
      login_message_hex: toHex(buildLoginMessage({ rpId: input.rp_id, username: input.username, challenge })),
      register_message_hex: toHex(buildRegisterMessage({ rpId: input.rp_id, username: input.username, publicKey })),
    }),
  );
}

async function flow(baseUrl, username = 'node_user') {
  let requests = 0;
  const api = new ApiClient({
    baseUrl,
    fetchImpl: (...fetchArgs) => {
      requests += 1;
      return fetch(...fetchArgs);
    },
  });
  const rpId = new URL(baseUrl).hostname;
  const base = { api, rpId, iterations: ITERATIONS };
  const report = {};

  const deviceA = new MemoryStore();
  const created = await createAccount({ ...base, store: deviceA, username, passphrase: PASSPHRASE });
  report.fingerprint = created.fingerprint;

  const session = await signIn({ ...base, store: deviceA, username, passphrase: PASSPHRASE });
  report.signInFingerprint = session.fingerprint;
  report.me = await api.me(session.token);

  const before = requests;
  try {
    await signIn({ ...base, store: deviceA, username, passphrase: 'a wrong passphrase!!' });
    report.wrongPassphrase = { error: null };
  } catch (error) {
    report.wrongPassphrase = { error: error.message, serverRequests: requests - before };
  }

  // a second device, restored from the backup file
  const { text } = exportBackup(created.vault);
  const deviceB = new MemoryStore();
  await importBackup({ store: deviceB, text });
  const session2 = await signIn({ ...base, store: deviceB, username, passphrase: PASSPHRASE });
  report.restoredDeviceSignedIn = (await api.me(session2.token)).username === username;

  // a brand-new device trying to register the same username
  try {
    await createAccount({ ...base, store: new MemoryStore(), username, passphrase: PASSPHRASE });
    report.duplicate = { error: null };
  } catch (error) {
    report.duplicate = { error: error.message };
  }

  await api.logout(session.token);
  try {
    await api.me(session.token);
    report.afterLogout = 200;
  } catch (error) {
    report.afterLogout = error.status;
  }
  console.log(JSON.stringify(report));
}

if (command === 'messages') await messages();
else if (command === 'flow') await flow(args[0], args[1]);
else {
  console.error('usage: node cli.mjs messages | flow <baseUrl> [username]');
  process.exit(2);
}