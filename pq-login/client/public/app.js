// UI wiring only. All protocol and crypto logic lives in ./src and is tested without a browser.
// No inline handlers or styles anywhere: the server's CSP forbids them.
import { ApiClient, ApiError } from './src/protocol.js';
import { IndexedDbStore } from './src/storage.js';
import { UserError, createAccount, exportBackup, importBackup, signIn } from './src/flows.js';

const $ = (id) => document.getElementById(id);

const rpId = location.hostname; // from the address bar, never from the server
const api = new ApiClient();
const store = new IndexedDbStore();

/** The session token lives in memory only. Reloading the page signs you out. */
let session = null;
let expiryTimer = null;

const TABS = ['signin', 'create', 'restore'];

function showAlert(kind, text) {
  const el = $('alert');
  el.textContent = text;
  el.className = `alert ${kind}`;
  el.hidden = false;
}

function clearAlert() {
  const el = $('alert');
  el.hidden = true;
  el.textContent = '';
}

function selectTab(name, { focus = false } = {}) {
  for (const t of TABS) {
    const tab = $(`tab-${t}`);
    const selected = t === name;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    $(`panel-${t}`).hidden = !selected;
    if (selected && focus) tab.focus();
  }
  clearAlert();
}

function describeError(error) {
  if (error instanceof UserError) return error.message;
  if (error instanceof ApiError) {
    if (error.status === 429) return 'Too many attempts. Wait a moment and try again.';
    return `The server returned an error (${error.status})${error.detail ? `: ${error.detail}` : ''}.`;
  }
  if (error instanceof TypeError) return 'Could not reach the server.';
  console.error(error);
  return 'Something went wrong.';
}

/** Run an action with the form's buttons disabled, since key derivation takes a noticeable moment. */
async function run(form, action) {
  const buttons = form.querySelectorAll('button');
  buttons.forEach((b) => (b.disabled = true));
  form.setAttribute('aria-busy', 'true');
  clearAlert();
  try {
    await action();
  } catch (error) {
    showAlert('error', describeError(error));
  } finally {
    buttons.forEach((b) => (b.disabled = false));
    form.removeAttribute('aria-busy');
  }
}

function showMember() {
  $('guest').hidden = true;
  $('member').hidden = false;
  $('member-username').textContent = session.username;
  $('member-fingerprint').textContent = session.fingerprint;
  $('member-expiry').textContent = new Date(session.expiresAt).toLocaleTimeString();
  clearTimeout(expiryTimer);
  expiryTimer = setTimeout(() => endSession('Your session expired. Sign in again.'), Math.max(0, session.expiresAt - Date.now()));
}

function endSession(message) {
  clearTimeout(expiryTimer);
  session = null;
  $('member').hidden = true;
  $('guest').hidden = false;
  selectTab('signin');
  if (message) showAlert('ok', message);
}

async function signInAs(username, passphrase) {
  const result = await signIn({ api, store, rpId, username, passphrase });
  session = {
    token: result.token,
    username,
    fingerprint: result.fingerprint,
    expiresAt: Date.now() + result.expiresIn * 1000,
  };
  showMember();
}

function downloadBackup(record) {
  const { filename, text } = exportBackup(record);
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---- tabs ------------------------------------------------------------------------------------

for (const name of TABS) {
  $(`tab-${name}`).addEventListener('click', () => selectTab(name));
  $(`tab-${name}`).addEventListener('keydown', (event) => {
    const i = TABS.indexOf(name);
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (step) {
      event.preventDefault();
      selectTab(TABS[(i + step + TABS.length) % TABS.length], { focus: true });
    } else if (event.key === 'Home' || event.key === 'End') {
      event.preventDefault();
      selectTab(event.key === 'Home' ? TABS[0] : TABS[TABS.length - 1], { focus: true });
    }
  });
}

// ---- forms -----------------------------------------------------------------------------------

$('panel-signin').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const username = $('signin-username').value.trim();
  const passphrase = $('signin-passphrase').value;
  run(form, async () => {
    try {
      await signInAs(username, passphrase);
    } finally {
      $('signin-passphrase').value = '';
    }
  });
});

$('panel-create').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const username = $('create-username').value.trim();
  const passphrase = $('create-passphrase').value;
  const confirm = $('create-confirm').value;
  run(form, async () => {
    try {
      if (passphrase !== confirm) throw new UserError('The two passphrases do not match.');
      const created = await createAccount({ api, store, rpId, username, passphrase });
      // Ask the browser not to evict the vault; harmless if it declines.
      try {
        await navigator.storage?.persist?.();
      } catch {
        /* ignore */
      }
      await signInAs(username, passphrase);
      if (created.storageError) {
        downloadBackup(created.vault);
        showAlert('error', 'Your account exists, but this browser could not store the key. A backup file was downloaded: keep it safe, it is the only copy.');
      } else {
        showAlert('ok', 'Account created. Download a key backup now: if this browser clears its data, the backup is the only way back in.');
      }
    } finally {
      $('create-passphrase').value = '';
      $('create-confirm').value = '';
    }
  });
});

$('panel-restore').addEventListener('submit', (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const file = $('restore-file').files[0];
  run(form, async () => {
    if (!file) throw new UserError('Choose a backup file first.');
    if (file.size > 64 * 1024) throw new UserError('That file is too large to be a key backup.');
    const record = await importBackup({ store, text: await file.text() });
    $('restore-file').value = '';
    $('signin-username').value = record.username;
    selectTab('signin');
    showAlert('ok', `Key restored for "${record.username}". Enter your passphrase to sign in.`);
    $('signin-passphrase').focus();
  });
});

$('download-backup').addEventListener('click', async () => {
  try {
    const record = await store.get(session.username);
    if (!record) throw new UserError('This device holds no key for this account.');
    downloadBackup(record);
  } catch (error) {
    showAlert('error', describeError(error));
  }
});

$('signout').addEventListener('click', async () => {
  const token = session?.token;
  endSession();
  try {
    if (token) await api.logout(token);
  } catch {
    /* the session is gone locally either way; the server copy expires on its own */
  }
  showAlert('ok', 'Signed out.');
});

// ---- startup ---------------------------------------------------------------------------------

if (!globalThis.crypto?.subtle || !globalThis.indexedDB) {
  showAlert('error', 'This page needs a secure context (HTTPS or localhost) with WebCrypto and IndexedDB. Sign-in is disabled.');
  document.querySelectorAll('#guest input, #guest button').forEach((el) => {
    if (!el.getAttribute('role')) el.disabled = true;
  });
}