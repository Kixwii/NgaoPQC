// Where encrypted vault records live on this device, keyed by username.
// Two implementations with one interface: IndexedDbStore (the browser) and MemoryStore (tests).
//
// Browsers may evict site storage (Safari does after about a week without a visit,
// and users can clear it), so a stored key is a convenience, not a backup. The UI
// therefore pushes the user to download a backup file after registration.

export class MemoryStore {
  #records = new Map();

  async get(username) {
    const record = this.#records.get(username);
    return record === undefined ? null : structuredClone(record);
  }

  async put(record) {
    this.#records.set(record.username, structuredClone(record));
  }

  async remove(username) {
    this.#records.delete(username);
  }

  async list() {
    return [...this.#records.keys()].sort();
  }
}

export class IndexedDbStore {
  #db = null;

  constructor({ name = 'pq-login', storeName = 'vaults', indexedDB = globalThis.indexedDB } = {}) {
    this.name = name;
    this.storeName = storeName;
    this.indexedDB = indexedDB;
  }

  #open() {
    if (this.#db === null) {
      this.#db = new Promise((resolve, reject) => {
        const request = this.indexedDB.open(this.name, 1);
        request.onupgradeneeded = () => request.result.createObjectStore(this.storeName, { keyPath: 'username' });
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => {
          this.#db = null;
          reject(request.error ?? new Error('could not open browser storage'));
        };
        request.onblocked = () => reject(new Error('browser storage is blocked by another tab'));
      });
    }
    return this.#db;
  }

  async #run(mode, action) {
    const db = await this.#open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(this.storeName, mode);
      const request = action(tx.objectStore(this.storeName));
      tx.oncomplete = () => resolve(request.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error ?? new Error('storage transaction aborted'));
    });
  }

  async get(username) {
    return (await this.#run('readonly', (store) => store.get(username))) ?? null;
  }

  async put(record) {
    await this.#run('readwrite', (store) => store.put(record));
  }

  async remove(username) {
    await this.#run('readwrite', (store) => store.delete(username));
  }

  async list() {
    const keys = await this.#run('readonly', (store) => store.getAllKeys());
    return keys.sort();
  }
}