// Aegis Vault browser extension popup (Chrome, Edge, Brave, Firefox).
//
// Security design:
// * No content scripts and no host permissions: web pages have no channel to
//   this extension. It only acts when the user clicks the toolbar button
//   (activeTab grants the current tab's URL at that moment).
// * The page origin is taken from the browser (tabs API), never from page
//   content, and only https pages (or http on localhost) are served.
// * The extension never sees or stores a password: "Copy" asks the desktop app
//   (via the background worker and the native host) to place the value on the
//   OS clipboard itself, after the user approved this site in the desktop app.
// * Nothing is persisted (no storage APIs).
// * All text from the vault is rendered with textContent, never innerHTML.

import {
  describe,
  normalizeOrigin,
  type BridgeMatch,
  type CopyField,
  type CopyOutcome,
  type ErrorCode,
  type LockOutcome,
  type Lookup,
  type PopupRequest,
} from './shared.js';

const api: typeof chrome = (globalThis as { browser?: typeof chrome }).browser ?? chrome;

const content = document.getElementById('content') as HTMLElement;
const statusEl = document.getElementById('status') as HTMLElement;
const originEl = document.getElementById('origin') as HTMLElement;
const siteEl = document.getElementById('site') as HTMLElement;
const lockBtn = document.getElementById('lock') as HTMLButtonElement;
const refreshBtn = document.getElementById('refresh') as HTMLButtonElement;

let origin = '';
let tabId: number | undefined;
let clipboardTimer: number | undefined;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

type Tone = 'info' | 'error' | 'warn' | 'ok';

function message(text: string, tone: Tone = 'info'): HTMLParagraphElement {
  return el('p', `message ${tone === 'info' ? '' : tone}`.trim(), text);
}

function show(...nodes: Node[]): void {
  content.replaceChildren(...nodes);
}

function setStatus(text: string, tone: Tone = 'info'): void {
  statusEl.textContent = text;
  statusEl.className = `status ${tone === 'info' ? '' : tone}`.trim();
}

/** Sends a request to the background worker, which owns all native-host traffic. */
async function ask<T>(request: PopupRequest): Promise<T | null> {
  try {
    const reply: unknown = await api.runtime.sendMessage(request);
    return (reply ?? null) as T | null;
  } catch {
    return null;
  }
}

function showFailure(code: ErrorCode, text: string = describe(code)): void {
  lockBtn.hidden = true;
  const retry = el('button', 'primary', 'Try again');
  retry.type = 'button';
  retry.addEventListener('click', () => void load(true));
  const tone: Tone = code === 'denied' || code === 'locked' || code === 'disabled' ? 'warn' : 'error';
  const actions = el('div', 'actions');
  actions.append(retry);
  show(message(text, tone), actions);
  retry.focus();
}

// --- Copy ----------------------------------------------------------------------

const FIELD_LABEL: Record<CopyField, string> = { username: 'Username', password: 'Password', totp: '2FA code' };

function showCopied(field: CopyField, title: string, secs: number): void {
  window.clearInterval(clipboardTimer);
  let left = secs;
  const paint = (): void => {
    if (secs === 0) setStatus(`${FIELD_LABEL[field]} for ${title} copied. Paste it now (Ctrl+V / ⌘V).`, 'ok');
    else if (left > 0) setStatus(`${FIELD_LABEL[field]} for ${title} copied. Paste it now (Ctrl+V / ⌘V) – the clipboard clears in ${left}s.`, 'ok');
    else setStatus('Clipboard cleared.');
  };
  paint();
  if (secs > 0) {
    clipboardTimer = window.setInterval(() => {
      left -= 1;
      paint();
      if (left <= 0) window.clearInterval(clipboardTimer);
    }, 1000);
  }
}

async function copy(match: BridgeMatch, field: CopyField, button: HTMLButtonElement): Promise<void> {
  const label = button.textContent ?? '';
  button.disabled = true;
  button.textContent = 'Copying…';
  setStatus('');
  const outcome = await ask<CopyOutcome>({ type: 'copy', origin, id: match.id, field, ...(tabId !== undefined && { tabId }) });
  button.disabled = false;

  if (outcome?.ok) {
    button.textContent = 'Copied ✓';
    window.setTimeout(() => (button.textContent = label), 1500);
    showCopied(field, match.title, outcome.clearsInSecs);
    return;
  }
  button.textContent = label;
  const code: ErrorCode = outcome ? outcome.code : 'internal';
  const text = outcome ? outcome.message : describe('internal');
  if (code === 'not_found') {
    void load(true);
  } else if (code === 'denied' || code === 'rate_limited' || code === 'internal' || code === 'invalid') {
    setStatus(text, code === 'denied' ? 'warn' : 'error'); // keep the list so the user can retry
  } else {
    showFailure(code, text);
  }
}

// --- Rendering --------------------------------------------------------------------

function renderMatches(matches: BridgeMatch[]): void {
  lockBtn.hidden = false;
  if (matches.length === 0) {
    show(
      message('No saved login matches this exact site.'),
      message('In the Aegis Vault app, add a login whose website address is exactly ' + origin + ' – then press Refresh.'),
    );
    return;
  }
  let firstPrimary: HTMLButtonElement | undefined;
  const cards = matches.map((m) => {
    const card = el('div', 'login');
    card.append(el('div', 'title', m.title), el('div', 'user', m.username || '(no username)'));
    const actions = el('div', 'actions');
    const buttons: [CopyField, string, boolean][] = [
      ['username', 'Copy username', m.username.length > 0],
      ['password', 'Copy password', true],
      ['totp', 'Copy 2FA code', m.has_totp],
    ];
    for (const [field, text, enabled] of buttons) {
      if (!enabled) continue;
      const b = el('button', field === 'password' ? 'primary' : '', text);
      b.type = 'button';
      b.addEventListener('click', () => void copy(m, field, b));
      actions.append(b);
      if (field === 'password' && !firstPrimary) firstPrimary = b;
    }
    card.append(actions);
    return card;
  });
  show(...cards);
  firstPrimary?.focus();
}

function render(result: Lookup | null): void {
  if (!result) {
    showFailure('internal');
  } else if (result.kind === 'matches') {
    renderMatches(result.matches);
  } else if (result.kind === 'failed') {
    showFailure(result.code, result.message);
  } else {
    showWaiting();
  }
}

function showWaiting(): void {
  show(
    message('Waiting for your approval in the Aegis Vault window…'),
    message(
      'Choose “Allow until the vault locks”. If this popup closes while you do, just click the Aegis Vault ' +
        'toolbar icon again – your answer is remembered.',
    ),
  );
}

async function load(force: boolean): Promise<void> {
  window.clearInterval(clipboardTimer);
  setStatus('');
  refreshBtn.disabled = true;
  try {
    const known = await ask<Lookup | null>({ type: 'state', origin });
    if (!force && known?.kind === 'matches') {
      renderMatches(known.matches);
      return;
    }
    if (known?.kind === 'pending') showWaiting();
    else show(message('Contacting Aegis Vault…'));
    // If the desktop app asks for approval this takes a while: say so.
    const hint = window.setTimeout(showWaiting, 1200);
    const result = await ask<Lookup>({ type: 'lookup', origin, force, ...(tabId !== undefined && { tabId }) });
    window.clearTimeout(hint);
    render(result);
  } finally {
    refreshBtn.disabled = false;
  }
}

async function main(): Promise<void> {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  const eligible = normalizeOrigin(tab?.url);
  if (!eligible) {
    show(
      message('Aegis Vault only offers logins on secure (https) web pages.', 'warn'),
      message('Open the site you want to log in to, then click the Aegis Vault icon again.'),
    );
    return;
  }
  origin = eligible;
  tabId = tab?.id;
  siteEl.hidden = false;
  refreshBtn.hidden = false;
  originEl.textContent = origin;
  await load(false);
}

refreshBtn.addEventListener('click', () => void load(true));

lockBtn.addEventListener('click', () => {
  lockBtn.disabled = true;
  void ask<LockOutcome>({ type: 'lock' }).then((outcome) => {
    lockBtn.disabled = false;
    lockBtn.hidden = true;
    window.clearInterval(clipboardTimer);
    setStatus('');
    if (outcome?.ok) show(message('Vault locked.', 'ok'));
    else showFailure(outcome ? outcome.code : 'internal', outcome?.message);
  });
});

void main();

export {};
