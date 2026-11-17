// Runs the real background worker against a fake browser API and fake native-host ports.
import assert from 'node:assert/strict';
import { before, beforeEach, test } from 'node:test';

// Timers must not keep the test process alive (the worker sets 60-80 s timers).
const realSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms, ...a) => {
  const t = realSetTimeout(fn, ms, ...a);
  t.unref?.();
  return t;
};

const ID = 'b'.repeat(32);
const ORIGIN = 'https://github.com';
const OTHER = 'https://example.com';
const MATCH = { id: ID, title: 'GitHub', username: 'octocat', has_totp: false };

let ports = [];
let badges = [];
let listener;

function makePort() {
  const port = {
    sent: [],
    disconnected: false,
    error: undefined,
    onMessage: { addListener: (f) => (port._message = f) },
    onDisconnect: { addListener: (f) => (port._disconnect = f) },
    postMessage: (m) => port.sent.push(m),
    disconnect: () => (port.disconnected = true),
    reply: (r) => port._message(r),
    // Chrome reports the reason through runtime.lastError, Firefox through port.error.
    fail(message, style = 'chrome') {
      if (style === 'firefox') port.error = { message };
      else chrome.runtime.lastError = { message };
      port._disconnect(port);
      chrome.runtime.lastError = undefined;
    },
  };
  return port;
}

globalThis.chrome = {
  runtime: {
    id: 'ext-id',
    lastError: undefined,
    getURL: (p) => `chrome-extension://ext-id/${p}`,
    connectNative: () => {
      const p = makePort();
      ports.push(p);
      return p;
    },
    onMessage: { addListener: (f) => (listener = f) },
  },
  action: {
    setBadgeText: async (a) => void badges.push(a),
    setBadgeBackgroundColor: async () => undefined,
  },
};

const POPUP = { id: 'ext-id', url: 'chrome-extension://ext-id/popup.html' };

/** Delivers a message like the browser would and resolves with the worker's reply. */
function send(message, sender = POPUP) {
  return new Promise((resolve) => {
    const handled = listener(message, sender, resolve);
    if (handled === false) resolve('__ignored__');
  });
}

const tick = () => new Promise((r) => setImmediate(r));
const ok = (result) => ({ status: 'ok', result });

before(async () => {
  await import('../.build/background.js');
});

beforeEach(async () => {
  // Drop cached state from the previous test.
  const p = send({ type: 'lock' });
  await tick();
  ports.at(-1)?.reply(ok({ kind: 'locked' }));
  await p;
  ports = [];
  badges = [];
});

test('lookup talks to the native host once and returns matches', async () => {
  const p = send({ type: 'lookup', origin: ORIGIN, tabId: 7 });
  await tick();
  assert.equal(ports.length, 1);
  assert.deepEqual(ports[0].sent, [{ type: 'LIST_MATCHES', origin: ORIGIN }]);
  ports[0].reply(ok({ kind: 'matches', matches: [MATCH] }));
  assert.deepEqual(await p, { kind: 'matches', matches: [MATCH] });
  assert.equal(ports[0].disconnected, true);
  assert.deepEqual(badges.at(-1), { tabId: 7, text: '1' });
});

test('an approval that outlives the popup is delivered to the next popup', async () => {
  const first = send({ type: 'lookup', origin: ORIGIN, tabId: 3 });
  await tick();
  // The popup closes (desktop window took focus); the user is still deciding.
  assert.deepEqual(await send({ type: 'state', origin: ORIGIN }), { kind: 'pending' });
  assert.deepEqual(badges.at(-1), { tabId: 3, text: '…' });
  // The user is asked again by a reopened popup: must reuse the in-flight request.
  const second = send({ type: 'lookup', origin: ORIGIN, tabId: 3 });
  await tick();
  assert.equal(ports.length, 1, 'no second prompt/process');
  ports[0].reply(ok({ kind: 'matches', matches: [MATCH] }));
  assert.deepEqual(await first, await second);
  // And a later popup sees the result without contacting the host again.
  assert.deepEqual(await send({ type: 'state', origin: ORIGIN }), { kind: 'matches', matches: [MATCH] });
  assert.deepEqual(await send({ type: 'lookup', origin: ORIGIN }), { kind: 'matches', matches: [MATCH] });
  assert.equal(ports.length, 1);
});

test('force refresh asks the host again', async () => {
  let p = send({ type: 'lookup', origin: ORIGIN });
  await tick();
  ports[0].reply(ok({ kind: 'matches', matches: [] }));
  await p;
  p = send({ type: 'lookup', origin: ORIGIN, force: true });
  await tick();
  assert.equal(ports.length, 2);
  ports[1].reply(ok({ kind: 'matches', matches: [MATCH] }));
  assert.deepEqual((await p).matches, [MATCH]);
});

test('denied is reported and not cached', async () => {
  const p = send({ type: 'lookup', origin: ORIGIN, tabId: 1 });
  await tick();
  ports[0].reply({ status: 'error', code: 'denied', message: 'x' });
  const r = await p;
  assert.equal(r.kind, 'failed');
  assert.equal(r.code, 'denied');
  assert.equal(await send({ type: 'state', origin: ORIGIN }), null);
  assert.deepEqual(badges.at(-1), { tabId: 1, text: '!' });
});

test('transport failures are classified for Chrome and Firefox', async () => {
  const cases = [
    ['Specified native messaging host not found.', 'chrome', 'not_installed'],
    ['No such native application com.aegis_vault.bridge', 'firefox', 'not_installed'],
    ['Native host has exited.', 'chrome', 'not_installed'],
    ['Access to the specified native messaging host is forbidden.', 'chrome', 'forbidden'],
  ];
  for (const [message, style, code] of cases) {
    const p = send({ type: 'lookup', origin: ORIGIN, force: true });
    await tick();
    ports.at(-1).fail(message, style);
    const r = await p;
    assert.equal(r.kind, 'failed', message);
    assert.equal(r.code, code, message);
  }
});

test('garbage from the host becomes an internal error', async () => {
  const p = send({ type: 'lookup', origin: ORIGIN });
  await tick();
  ports[0].reply({ status: 'ok', result: { kind: 'matches', matches: [{ nope: 1 }] } });
  assert.equal((await p).code, 'internal');
});

test('copy relays only ids and returns no secret', async () => {
  const p = send({ type: 'copy', origin: ORIGIN, id: ID, field: 'password', tabId: 2 });
  await tick();
  assert.deepEqual(ports[0].sent, [{ type: 'COPY_FIELD', origin: ORIGIN, id: ID, field: 'password' }]);
  ports[0].reply(ok({ kind: 'copied', clears_in_secs: 30 }));
  assert.deepEqual(await p, { ok: true, clearsInSecs: 30 });
  assert.deepEqual(badges.at(-1), { tabId: 2, text: '✓' });
});

test('copy waits for a slow approval and still succeeds', async () => {
  const p = send({ type: 'copy', origin: ORIGIN, id: ID, field: 'username' });
  await tick();
  await new Promise((r) => realSetTimeout(r, 30)); // user takes a moment in the desktop window
  ports[0].reply(ok({ kind: 'copied', clears_in_secs: 20 }));
  assert.equal((await p).ok, true);
});

test('locking or an unreachable desktop app drops every cached list', async () => {
  for (const o of [ORIGIN, OTHER]) {
    const p = send({ type: 'lookup', origin: o });
    await tick();
    ports.at(-1).reply(ok({ kind: 'matches', matches: [MATCH] }));
    await p;
  }
  const c = send({ type: 'copy', origin: ORIGIN, id: ID, field: 'password' });
  await tick();
  ports.at(-1).reply({ status: 'error', code: 'locked', message: 'x' });
  const r = await c;
  assert.deepEqual([r.ok, r.code], [false, 'locked']);
  assert.equal(await send({ type: 'state', origin: ORIGIN }), null);
  assert.equal(await send({ type: 'state', origin: OTHER }), null);
});

test('lock clears the cache even when the host is unreachable', async () => {
  let p = send({ type: 'lookup', origin: ORIGIN });
  await tick();
  ports.at(-1).reply(ok({ kind: 'matches', matches: [MATCH] }));
  await p;
  p = send({ type: 'lock' });
  await tick();
  ports.at(-1).fail('Native host has exited.');
  assert.equal((await p).ok, false);
  assert.equal(await send({ type: 'state', origin: ORIGIN }), null);
});

test('only the extension’s own pages can talk to the worker', async () => {
  const req = { type: 'lookup', origin: ORIGIN };
  assert.equal(await send(req, { id: 'someone-else', url: 'chrome-extension://ext-id/popup.html' }), '__ignored__');
  assert.equal(await send(req, { id: 'ext-id', url: 'https://evil.example/' }), '__ignored__');
  assert.equal(await send(req, { id: 'ext-id' }), '__ignored__');
  assert.equal(ports.length, 0);
});

test('invalid requests never reach the native host', async () => {
  for (const bad of [{ type: 'copy', origin: ORIGIN, id: '../../x', field: 'password' }, { type: 'lookup', origin: 'http://github.com' }, { type: 'dump' }, 'x']) {
    const r = await send(bad);
    assert.equal(r.ok, false);
    assert.equal(r.code, 'invalid');
  }
  assert.equal(ports.length, 0);
});
