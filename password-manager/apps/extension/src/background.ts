// Aegis Vault background worker (Chrome service worker / Firefox event page).
//
// Why it exists: when the desktop app shows its approval prompt it takes the
// keyboard focus, and browsers close a toolbar popup the moment it loses focus.
// Without this worker the pending request died with the popup and the user's
// "Allow" went nowhere. The worker owns every native-host call, so the answer
// still arrives, and the next click on the toolbar icon shows the result.
//
// Security design (unchanged by the worker):
// * No content scripts, no host permissions, no externally_connectable: web
//   pages have no channel to this extension. The only sender it accepts is one
//   of its own extension pages.
// * It never sees a password: "copy" asks the desktop app (through the native
//   host) to put the value on the OS clipboard itself.
// * Nothing is persisted (no chrome.storage). The only state is the list of
//   login titles/usernames returned for a site, kept in memory for a minute so
//   a reopened popup can show it, and dropped as soon as the vault locks.

import {
  HOST,
  describe,
  parseHostResponse,
  parsePopupRequest,
  toErrorCode,
  transportErrorCode,
  type BridgeResponse,
  type CopyField,
  type CopyOutcome,
  type ErrorCode,
  type HostRequest,
  type LockOutcome,
  type Lookup,
  type PopupRequest,
} from './shared.js';

// Firefox exposes promise-based APIs as `browser`; Chrome as `chrome`.
const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

/** The desktop app waits up to 60 s for the user to answer an approval prompt. */
const HOST_TIMEOUT_MS = 80_000;
/** How long a list of matches stays available for a reopened popup. */
const FRESH_MS = 60_000;
const BADGE_CLEAR_MS = 60_000;

function failure(code: ErrorCode): BridgeResponse {
  return { status: 'error', code, message: describe(code) };
}

/**
 * One request to the native host. A connected port (rather than
 * sendNativeMessage) keeps the worker alive while the user is answering the
 * approval prompt in the desktop app.
 */
function callHost(request: HostRequest): Promise<BridgeResponse> {
  return new Promise((resolve) => {
    let settled = false;
    let port: chrome.runtime.Port | undefined;

    const finish = (response: BridgeResponse): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        port?.disconnect();
      } catch {
        /* already closed */
      }
      resolve(response);
    };

    const timer = setTimeout(() => finish(failure('unavailable')), HOST_TIMEOUT_MS);
    try {
      port = api.runtime.connectNative(HOST);
      port.onMessage.addListener((raw: unknown) => finish(parseHostResponse(raw)));
      port.onDisconnect.addListener((p: chrome.runtime.Port) => {
        // Chrome reports the reason in runtime.lastError, Firefox in port.error.
        const reason =
          (p as { error?: { message?: string } }).error?.message ?? api.runtime.lastError?.message ?? '';
        finish(failure(transportErrorCode(reason)));
      });
      port.postMessage(request);
    } catch {
      finish(failure('not_installed'));
    }
  });
}

// --- Per-site result cache (in memory only) -------------------------------------

interface Entry {
  state: Lookup;
  at: number;
  inflight?: Promise<Lookup>;
}

const entries = new Map<string, Entry>();

function cachedState(origin: string): Lookup | null {
  const e = entries.get(origin);
  if (!e) return null;
  if (e.inflight) return { kind: 'pending' };
  if (Date.now() - e.at > FRESH_MS) {
    entries.delete(origin);
    return null;
  }
  return e.state;
}

// --- Toolbar badge: tells the user what happened while the popup was closed -----

type BadgeKind = 'pending' | 'ready' | 'copied' | 'error';

async function setBadge(tabId: number | undefined, kind: BadgeKind, count = 0): Promise<void> {
  if (tabId === undefined) return;
  const text = kind === 'pending' ? '…' : kind === 'ready' ? String(Math.min(count, 99)) : kind === 'copied' ? '✓' : '!';
  const color = kind === 'error' ? '#dc2626' : kind === 'pending' ? '#d97706' : '#059669';
  try {
    await api.action.setBadgeBackgroundColor({ tabId, color });
    await api.action.setBadgeText({ tabId, text });
    setTimeout(() => void api.action.setBadgeText({ tabId, text: '' }).catch(() => undefined), BADGE_CLEAR_MS);
  } catch {
    /* the tab may be gone */
  }
}

// --- Operations -------------------------------------------------------------------

function lookup(origin: string, tabId: number | undefined, force: boolean): Promise<Lookup> {
  const existing = entries.get(origin);
  if (existing?.inflight) return existing.inflight;
  if (!force) {
    const cached = cachedState(origin);
    if (cached?.kind === 'matches') return Promise.resolve(cached);
  }

  const inflight = callHost({ type: 'LIST_MATCHES', origin }).then((response): Lookup => {
    if (response.status === 'ok' && response.result.kind === 'matches') {
      const { matches } = response.result;
      entries.set(origin, { state: { kind: 'matches', matches }, at: Date.now() });
      void setBadge(tabId, 'ready', matches.length);
      return { kind: 'matches', matches };
    }
    entries.delete(origin);
    const code = response.status === 'error' ? toErrorCode(response.code) : 'internal';
    if (code === 'locked' || code === 'unavailable') entries.clear();
    void setBadge(tabId, 'error');
    return { kind: 'failed', code, message: describe(code) };
  });
  entries.set(origin, { state: { kind: 'pending' }, at: Date.now(), inflight });
  void setBadge(tabId, 'pending');
  return inflight;
}

async function copy(origin: string, id: string, field: CopyField, tabId: number | undefined): Promise<CopyOutcome> {
  const response = await callHost({ type: 'COPY_FIELD', origin, id, field });
  if (response.status === 'ok' && response.result.kind === 'copied') {
    void setBadge(tabId, 'copied');
    return { ok: true, clearsInSecs: response.result.clears_in_secs };
  }
  const code = response.status === 'error' ? toErrorCode(response.code) : 'internal';
  if (code === 'locked' || code === 'unavailable') entries.clear();
  if (code === 'not_found') entries.delete(origin);
  return { ok: false, code, message: describe(code) };
}

async function lock(): Promise<LockOutcome> {
  const response = await callHost({ type: 'LOCK' });
  entries.clear();
  if (response.status === 'ok') return { ok: true };
  const code = toErrorCode(response.code);
  return { ok: false, code, message: describe(code) };
}

function handle(request: PopupRequest): Promise<unknown> {
  switch (request.type) {
    case 'state':
      return Promise.resolve(cachedState(request.origin));
    case 'lookup':
      return lookup(request.origin, request.tabId, request.force === true);
    case 'copy':
      return copy(request.origin, request.id, request.field, request.tabId);
    case 'lock':
      return lock();
  }
}

// --- Messages from the popup (and nothing else) -------------------------------------

api.runtime.onMessage.addListener((raw: unknown, sender: chrome.runtime.MessageSender, sendResponse: (r: unknown) => void) => {
  const ownPages = api.runtime.getURL('');
  if (sender.id !== api.runtime.id || !(sender.url ?? '').startsWith(ownPages)) return false;
  const request = parsePopupRequest(raw);
  if (!request) {
    sendResponse({ ok: false, code: 'invalid', message: describe('invalid') });
    return false;
  }
  void handle(request).then(sendResponse);
  return true; // reply asynchronously
});

export {};
