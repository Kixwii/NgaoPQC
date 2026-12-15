// Wire protocol for PQ Login: byte encodings, the exact messages that get signed,
// and the HTTP API. No DOM, no storage, so it runs unchanged in the browser and in
// Node (tests/test_interop.py checks it against the Python server byte for byte).

export const USERNAME_RE = /^[A-Za-z0-9_.-]{3,32}$/;

const encoder = new TextEncoder();
export const utf8 = (text) => encoder.encode(text);

export class ProtocolError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ProtocolError';
  }
}

// ---- encodings --------------------------------------------------------------------

export function b64encode(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function b64decode(text) {
  if (typeof text !== 'string' || text.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) {
    throw new ProtocolError('not valid base64');
  }
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) {
    throw new ProtocolError('not valid hex');
  }
  return Uint8Array.from({ length: hex.length / 2 }, (_, i) => parseInt(hex.slice(2 * i, 2 * i + 2), 16));
}

// ---- the messages that get signed ------------------------------------------------------

/** Concatenate parts, each prefixed by its 2-byte big-endian length (same as app/crypto.py `_frame`). */
export function frame(parts) {
  let total = 0;
  for (const part of parts) {
    if (part.length > 0xffff) throw new ProtocolError('part too long to frame');
    total += 2 + part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out[offset++] = part.length >> 8;
    out[offset++] = part.length & 0xff;
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** What the client signs to log in. `rpId` is the site's own hostname, taken from the page, never from the server. */
export function buildLoginMessage({ rpId, username, challenge }) {
  return frame([utf8('pq-login-challenge'), utf8(rpId), utf8(username), challenge]);
}

/** What the client signs to register: proof that it holds the private key for `publicKey`. */
export function buildRegisterMessage({ rpId, username, publicKey }) {
  return frame([utf8('pq-login-register'), utf8(rpId), utf8(username), publicKey]);
}

// ---- HTTP API ----------------------------------------------------------------------

export class ApiError extends Error {
  constructor(status, detail) {
    super(typeof detail === 'string' ? detail : `request failed (HTTP ${status})`);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

export class ApiClient {
  constructor({ baseUrl = '', fetchImpl = globalThis.fetch.bind(globalThis) } = {}) {
    this.baseUrl = baseUrl;
    this.fetchImpl = fetchImpl;
  }

  async #request(method, path, { body, token } = {}) {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    const response = await this.fetchImpl(this.baseUrl + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store',
      credentials: 'omit', // we authenticate with a bearer token, never cookies
    });
    if (response.status === 204) return null;
    let data = null;
    try {
      data = await response.json();
    } catch {
      /* non-JSON error body */
    }
    if (!response.ok) throw new ApiError(response.status, data?.detail ?? null);
    return data;
  }

  params() {
    return this.#request('GET', '/params');
  }

  register({ username, publicKey, signature }) {
    return this.#request('POST', '/register', { body: { username, public_key: publicKey, signature } });
  }

  challenge(username) {
    return this.#request('POST', '/login/challenge', { body: { username } });
  }

  verify({ username, challenge, signature }) {
    return this.#request('POST', '/login/verify', { body: { username, challenge, signature } });
  }

  me(token) {
    return this.#request('GET', '/me', { token });
  }

  logout(token) {
    return this.#request('POST', '/logout', { token });
  }
}