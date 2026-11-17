import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describe, normalizeOrigin, parseHostResponse, parsePopupRequest, toErrorCode, transportErrorCode } from '../.build/shared.js';

const ID = 'a'.repeat(32);

test('normalizeOrigin serves https and loopback http only', () => {
  assert.equal(normalizeOrigin('https://github.com/login?x=1#y'), 'https://github.com');
  assert.equal(normalizeOrigin('https://sub.example.com:8443/a'), 'https://sub.example.com:8443');
  assert.equal(normalizeOrigin('http://localhost:3000/x'), 'http://localhost:3000');
  assert.equal(normalizeOrigin('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  for (const bad of ['http://example.com', 'ftp://example.com', 'chrome://settings', 'about:blank', 'file:///etc/passwd', 'https://user:pw@example.com', 'javascript:alert(1)', '', undefined, null, 'not a url']) {
    assert.equal(normalizeOrigin(bad), null, String(bad));
  }
});

test('parsePopupRequest accepts well-formed messages', () => {
  assert.deepEqual(parsePopupRequest({ type: 'lock' }), { type: 'lock' });
  assert.deepEqual(parsePopupRequest({ type: 'state', origin: 'https://github.com' }), { type: 'state', origin: 'https://github.com' });
  assert.deepEqual(parsePopupRequest({ type: 'lookup', origin: 'https://github.com', tabId: 4, force: true }), { type: 'lookup', origin: 'https://github.com', tabId: 4, force: true });
  assert.deepEqual(parsePopupRequest({ type: 'copy', origin: 'https://github.com', id: ID, field: 'password' }), { type: 'copy', origin: 'https://github.com', id: ID, field: 'password' });
});

test('parsePopupRequest rejects anything else', () => {
  const o = 'https://github.com';
  for (const bad of [
    null, 'x', 5, [], {}, { type: 'nope' },
    { type: 'state' }, { type: 'state', origin: 'http://github.com' },
    { type: 'state', origin: 'https://github.com/path' }, // must already be an origin
    { type: 'state', origin: 'https://user:pw@github.com' },
    { type: 'lookup', origin: o, tabId: -1 }, { type: 'lookup', origin: o, tabId: 1.5 }, { type: 'lookup', origin: o, tabId: '1' },
    { type: 'lookup', origin: o, force: 'yes' },
    { type: 'copy', origin: o, id: 'short', field: 'password' },
    { type: 'copy', origin: o, id: ID.toUpperCase(), field: 'password' },
    { type: 'copy', origin: o, id: ID, field: 'notes' },
    { type: 'copy', origin: o, id: ID },
  ]) {
    assert.equal(parsePopupRequest(bad), null, JSON.stringify(bad));
  }
});

test('parseHostResponse validates the native host reply', () => {
  const m = { id: ID, title: 'GitHub', username: 'octocat', has_totp: true };
  assert.deepEqual(parseHostResponse({ status: 'ok', result: { kind: 'matches', matches: [m] } }), { status: 'ok', result: { kind: 'matches', matches: [m] } });
  assert.deepEqual(parseHostResponse({ status: 'ok', result: { kind: 'copied', clears_in_secs: 30 } }), { status: 'ok', result: { kind: 'copied', clears_in_secs: 30 } });
  assert.equal(parseHostResponse({ status: 'error', code: 'denied', message: 'x' }).code, 'denied');
  // Unknown extra fields from a matches item are dropped: a password could never be forwarded to the UI.
  const leaked = parseHostResponse({ status: 'ok', result: { kind: 'matches', matches: [{ ...m, password: 'hunter2' }] } });
  assert.equal(JSON.stringify(leaked).includes('hunter2'), false);
  for (const bad of [null, 'x', {}, { status: 'ok' }, { status: 'ok', result: { kind: 'matches', matches: 'x' } },
    { status: 'ok', result: { kind: 'matches', matches: [{ id: 1 }] } }, { status: 'ok', result: { kind: 'copied', clears_in_secs: -1 } },
    { status: 'ok', result: { kind: 'copied', clears_in_secs: 'x' } }, { status: 'ok', result: { kind: 'wat' } }, { status: 'error' }]) {
    assert.deepEqual(parseHostResponse(bad), { status: 'error', code: 'internal', message: 'Unexpected reply from Aegis Vault.' }, JSON.stringify(bad));
  }
});

test('error classification and wording', () => {
  assert.equal(toErrorCode('denied'), 'denied');
  assert.equal(toErrorCode('something_new'), 'internal');
  assert.equal(transportErrorCode('Specified native messaging host not found.'), 'not_installed');
  assert.equal(transportErrorCode('No such native application com.aegis_vault.bridge'), 'not_installed');
  assert.equal(transportErrorCode('Native host has exited.'), 'not_installed');
  assert.equal(transportErrorCode('Access to the specified native messaging host is forbidden.'), 'forbidden');
  for (const c of ['not_installed', 'forbidden', 'unavailable', 'locked', 'disabled', 'denied', 'not_found', 'invalid', 'rate_limited', 'internal']) {
    assert.ok(describe(c).length > 20, c);
  }
});
