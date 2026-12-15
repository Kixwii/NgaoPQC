import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import {
  ApiClient,
  ApiError,
  ProtocolError,
  USERNAME_RE,
  b64decode,
  b64encode,
  buildLoginMessage,
  buildRegisterMessage,
  frame,
  fromHex,
  toHex,
  utf8,
} from '../public/src/protocol.js';

const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

test('login and register messages match the Python server byte for byte (known-answer vectors)', () => {
  assert.ok(vectors.length >= 2);
  for (const v of vectors) {
    const challenge = fromHex(v.challenge_hex);
    const publicKey = fromHex(v.public_key_hex);
    assert.equal(toHex(buildLoginMessage({ rpId: v.rp_id, username: v.username, challenge })), v.login_message_hex, v.name);
    assert.equal(
      toHex(buildRegisterMessage({ rpId: v.rp_id, username: v.username, publicKey })),
      v.register_message_hex,
      v.name,
    );
  }
});

test('framing is unambiguous: moving a byte between parts changes the output', () => {
  const a = frame([utf8('ab'), utf8('c')]);
  const b = frame([utf8('a'), utf8('bc')]);
  assert.notDeepEqual(a, b);
  assert.deepEqual(frame([]), new Uint8Array(0));
  assert.deepEqual(frame([new Uint8Array(0)]), Uint8Array.of(0, 0));
});

test('framing writes a two-byte big-endian length and rejects parts over 65535 bytes', () => {
  assert.deepEqual(frame([new Uint8Array(258)]).subarray(0, 2), Uint8Array.of(1, 2));
  assert.equal(frame([new Uint8Array(0xffff)]).length, 2 + 0xffff);
  assert.throws(() => frame([new Uint8Array(0x10000)]), ProtocolError);
});

test('login and register messages for the same inputs differ (domain separation)', () => {
  const challenge = new Uint8Array(32);
  const login = buildLoginMessage({ rpId: 'localhost', username: 'alice', challenge });
  const register = buildRegisterMessage({ rpId: 'localhost', username: 'alice', publicKey: challenge });
  assert.notDeepEqual(login, register);
});

test('the signed message binds the site: a different rpId gives a different message', () => {
  const challenge = new Uint8Array(32);
  const here = buildLoginMessage({ rpId: 'bank.example', username: 'alice', challenge });
  const phish = buildLoginMessage({ rpId: 'bank-example.evil', username: 'alice', challenge });
  assert.notDeepEqual(here, phish);
});

test('base64 round-trips for many lengths, including signature size', () => {
  for (const length of [0, 1, 2, 3, 4, 31, 32, 100, 1952, 3309, 40_000]) {
    const bytes = new Uint8Array(length).map((_, i) => (i * 31 + 7) & 0xff);
    assert.deepEqual(b64decode(b64encode(bytes)), bytes, `length ${length}`);
  }
});

test('base64 decoding rejects malformed input', () => {
  for (const bad of ['abc', 'ab=c', '@@@@', 'YWJj\n', 'YQ=', 42, null, undefined]) {
    assert.throws(() => b64decode(bad), ProtocolError, String(bad));
  }
});

test('hex round-trips and rejects malformed input', () => {
  assert.equal(toHex(Uint8Array.of(0, 15, 16, 255)), '000f10ff');
  assert.deepEqual(fromHex('000F10ff'), Uint8Array.of(0, 15, 16, 255));
  for (const bad of ['0', 'zz', '0g']) assert.throws(() => fromHex(bad), ProtocolError);
});

test('username pattern matches the server rule, including the trailing-newline case', () => {
  for (const ok of ['alice', 'Bob_the.Builder-99', 'a.b', 'x'.repeat(32)]) assert.ok(USERNAME_RE.test(ok), ok);
  for (const bad of ['al', 'x'.repeat(33), 'alice\n', ' alice', 'ali ce', 'alicé', 'a/b', '']) {
    assert.ok(!USERNAME_RE.test(bad), JSON.stringify(bad));
  }
});

// ---- ApiClient ------------------------------------------------------------------------

function fakeFetch(handler) {
  const requests = [];
  const fetchImpl = async (url, init) => {
    requests.push({ url, init });
    const { status = 200, body } = handler(url, init);
    return {
      status,
      ok: status >= 200 && status < 300,
      json: async () => {
        if (body === undefined) throw new SyntaxError('no body');
        return body;
      },
    };
  };
  return { fetchImpl, requests };
}

test('ApiClient sends JSON, a bearer token, no cookies and no caching', async () => {
  const { fetchImpl, requests } = fakeFetch(() => ({ body: { ok: true } }));
  const api = new ApiClient({ baseUrl: 'http://x', fetchImpl });
  await api.challenge('alice');
  await api.me('tok123');
  assert.equal(requests[0].url, 'http://x/login/challenge');
  assert.equal(requests[0].init.method, 'POST');
  assert.deepEqual(JSON.parse(requests[0].init.body), { username: 'alice' });
  assert.equal(requests[0].init.headers['Content-Type'], 'application/json');
  assert.equal(requests[0].init.credentials, 'omit');
  assert.equal(requests[0].init.cache, 'no-store');
  assert.equal(requests[1].init.headers.Authorization, 'Bearer tok123');
  assert.equal(requests[1].init.body, undefined);
});

test('ApiClient uses the field names the server expects', async () => {
  const { fetchImpl, requests } = fakeFetch(() => ({ body: {} }));
  const api = new ApiClient({ fetchImpl });
  await api.register({ username: 'u', publicKey: 'PK', signature: 'SIG' });
  await api.verify({ username: 'u', challenge: 'CH', signature: 'SIG' });
  assert.deepEqual(JSON.parse(requests[0].init.body), { username: 'u', public_key: 'PK', signature: 'SIG' });
  assert.deepEqual(JSON.parse(requests[1].init.body), { username: 'u', challenge: 'CH', signature: 'SIG' });
});

test('ApiClient turns HTTP errors into ApiError with status and the server detail', async () => {
  // the base URL doubles as a switch for which canned response comes back
  const { fetchImpl } = fakeFetch((url) =>
    url.startsWith('/conflict')
      ? { status: 409, body: { detail: 'username already taken' } }
      : url.startsWith('/invalid')
        ? { status: 422, body: { detail: [{ loc: ['body'], msg: 'field required' }] } }
        : { status: 502 }, // and no JSON body at all
  );
  const request = (prefix) => new ApiClient({ baseUrl: prefix, fetchImpl }).params();
  await assert.rejects(
    request('/conflict'),
    (e) => e instanceof ApiError && e.status === 409 && e.message === 'username already taken',
  );
  await assert.rejects(request('/invalid'), (e) => e instanceof ApiError && e.status === 422 && /HTTP 422/.test(e.message));
  await assert.rejects(request('/other'), (e) => e instanceof ApiError && e.status === 502);
});

test('ApiClient returns null for 204 responses (logout)', async () => {
  const { fetchImpl } = fakeFetch(() => ({ status: 204 }));
  assert.equal(await new ApiClient({ fetchImpl }).logout('tok'), null);
});