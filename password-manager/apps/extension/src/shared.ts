// Types, validation and user-facing messages shared by the background worker
// and the popup. Nothing in here touches the browser APIs, so it is unit-tested
// directly under Node (tests/shared.test.mjs).

/** Native messaging host registered by scripts/install-native-host.*. */
export const HOST = 'com.aegis_vault.bridge';

export type CopyField = 'username' | 'password' | 'totp';

/** Metadata of a saved login. Never contains a secret. */
export interface BridgeMatch {
  id: string;
  title: string;
  username: string;
  has_totp: boolean;
}

// --- Protocol with the native host (mirrors crates/ipc/src/bridge.rs) -------

export type HostRequest =
  | { type: 'PING' }
  | { type: 'STATUS' }
  | { type: 'LOCK' }
  | { type: 'LIST_MATCHES'; origin: string }
  | { type: 'COPY_FIELD'; origin: string; id: string; field: CopyField };

export type BridgeResult =
  | { kind: 'pong'; version: number }
  | { kind: 'status'; locked: boolean }
  | { kind: 'matches'; matches: BridgeMatch[] }
  | { kind: 'copied'; clears_in_secs: number }
  | { kind: 'locked' };

export type BridgeResponse = { status: 'ok'; result: BridgeResult } | { status: 'error'; code: string; message: string };

// --- Protocol between the popup and the background worker -------------------

export type ErrorCode =
  | 'not_installed' // the browser cannot find or start the native host
  | 'forbidden' // the browser refused to start the host for this extension
  | 'unavailable' // desktop app not running / locked / browser access off
  | 'locked'
  | 'disabled'
  | 'denied'
  | 'not_found'
  | 'invalid'
  | 'rate_limited'
  | 'internal';

export interface Failure {
  ok: false;
  code: ErrorCode;
  message: string;
}

export type Lookup =
  | { kind: 'pending' }
  | { kind: 'matches'; matches: BridgeMatch[] }
  | { kind: 'failed'; code: ErrorCode; message: string };

export type CopyOutcome = { ok: true; clearsInSecs: number } | Failure;
export type LockOutcome = { ok: true } | Failure;

export type PopupRequest =
  | { type: 'state'; origin: string }
  | { type: 'lookup'; origin: string; tabId?: number; force?: boolean }
  | { type: 'copy'; origin: string; id: string; field: CopyField; tabId?: number }
  | { type: 'lock' };

// --- Validation ---------------------------------------------------------------

/**
 * Canonical origin of a page URL, or null when the page is not eligible:
 * only https pages (and http on loopback, for local development) are served,
 * and URLs with embedded credentials are refused.
 */
export function normalizeOrigin(raw: string | undefined | null): string | null {
  if (!raw) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.username || url.password) return null;
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) return url.origin;
  return null;
}

const ID_RE = /^[0-9a-f]{32}$/;
const FIELDS: readonly string[] = ['username', 'password', 'totp'];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function optionalTabId(v: unknown): number | undefined | null {
  if (v === undefined) return undefined;
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

/** Strictly validates a message received from an extension page. */
export function parsePopupRequest(raw: unknown): PopupRequest | null {
  if (!isRecord(raw) || typeof raw.type !== 'string') return null;
  if (raw.type === 'lock') return { type: 'lock' };
  const origin = typeof raw.origin === 'string' && normalizeOrigin(raw.origin) === raw.origin ? raw.origin : null;
  if (!origin) return null;
  const tabId = optionalTabId(raw.tabId);
  if (tabId === null) return null;
  switch (raw.type) {
    case 'state':
      return { type: 'state', origin };
    case 'lookup':
      if (raw.force !== undefined && typeof raw.force !== 'boolean') return null;
      return { type: 'lookup', origin, ...(tabId !== undefined && { tabId }), ...(raw.force === true && { force: true }) };
    case 'copy': {
      const id = raw.id;
      const field = raw.field;
      if (typeof id !== 'string' || !ID_RE.test(id)) return null;
      if (typeof field !== 'string' || !FIELDS.includes(field)) return null;
      return { type: 'copy', origin, id, field: field as CopyField, ...(tabId !== undefined && { tabId }) };
    }
    default:
      return null;
  }
}

/** Validates a reply from the native host; anything unexpected becomes an error. */
export function parseHostResponse(raw: unknown): BridgeResponse {
  const bad: BridgeResponse = { status: 'error', code: 'internal', message: 'Unexpected reply from Aegis Vault.' };
  if (!isRecord(raw)) return bad;
  if (raw.status === 'error') {
    return typeof raw.code === 'string' ? { status: 'error', code: raw.code, message: String(raw.message ?? '') } : bad;
  }
  if (raw.status !== 'ok' || !isRecord(raw.result)) return bad;
  const r = raw.result;
  switch (r.kind) {
    case 'pong':
      return typeof r.version === 'number' ? { status: 'ok', result: { kind: 'pong', version: r.version } } : bad;
    case 'status':
      return typeof r.locked === 'boolean' ? { status: 'ok', result: { kind: 'status', locked: r.locked } } : bad;
    case 'locked':
      return { status: 'ok', result: { kind: 'locked' } };
    case 'copied':
      return typeof r.clears_in_secs === 'number' && Number.isFinite(r.clears_in_secs) && r.clears_in_secs >= 0
        ? { status: 'ok', result: { kind: 'copied', clears_in_secs: r.clears_in_secs } }
        : bad;
    case 'matches': {
      if (!Array.isArray(r.matches)) return bad;
      const matches: BridgeMatch[] = [];
      for (const m of r.matches as unknown[]) {
        if (!isRecord(m) || typeof m.id !== 'string' || typeof m.title !== 'string') return bad;
        if (typeof m.username !== 'string' || typeof m.has_totp !== 'boolean') return bad;
        matches.push({ id: m.id, title: m.title, username: m.username, has_totp: m.has_totp });
      }
      return { status: 'ok', result: { kind: 'matches', matches } };
    }
    default:
      return bad;
  }
}

const KNOWN_CODES: readonly ErrorCode[] = [
  'not_installed',
  'forbidden',
  'locked',
  'disabled',
  'denied',
  'not_found',
  'invalid',
  'rate_limited',
  'unavailable',
  'internal',
];

/** Maps an error code from the desktop app to one the popup knows. */
export function toErrorCode(code: string): ErrorCode {
  return (KNOWN_CODES as readonly string[]).includes(code) ? (code as ErrorCode) : 'internal';
}

/** Classifies a native messaging connection failure reported by the browser. */
export function transportErrorCode(browserMessage: string): ErrorCode {
  if (/forbidden|not allowed|not permitted/i.test(browserMessage)) return 'forbidden';
  return 'not_installed';
}

/** Clear, actionable text for every failure the popup can show. */
export function describe(code: ErrorCode): string {
  switch (code) {
    case 'not_installed':
      return (
        "The browser can't start the Aegis Vault native host. Run scripts/install-native-host.sh " +
        '(Linux) or scripts\\install-native-host.ps1 (Windows), then restart the browser.'
      );
    case 'forbidden':
      return (
        'The browser refused to start the native host for this extension. Run the install script again ' +
        '(it registers this extension), then restart the browser.'
      );
    case 'unavailable':
      return (
        "Can't reach Aegis Vault. Open the desktop app, unlock your vault and make sure " +
        'Settings → Allow the browser extension is on.'
      );
    case 'locked':
      return 'Your vault is locked. Unlock it in the Aegis Vault desktop app, then try again.';
    case 'disabled':
      return 'Browser access is turned off. Turn on Settings → Allow the browser extension in Aegis Vault.';
    case 'denied':
      return 'This site was not approved. Try again and choose “Allow until the vault locks” in the desktop app.';
    case 'not_found':
      return 'That login no longer exists in your vault. Refresh the list.';
    case 'rate_limited':
      return 'Too many requests. Wait a few seconds and try again.';
    case 'invalid':
    case 'internal':
      return 'Something went wrong talking to Aegis Vault. Try again.';
  }
}
