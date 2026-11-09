// Aegis Vault browser extension popup.
//
// Security design:
// * No content scripts, no host permissions, no background page: web pages
//   have no channel to this extension at all. It only runs when the user
//   clicks the toolbar button (activeTab grants the current tab's URL then).
// * The page origin is taken from the browser (chrome.tabs), never from page
//   content, and only https pages (or http on localhost) are served.
// * The extension never sees or stores a password: "Copy" asks the desktop
//   app (via the native host) to place the value on the OS clipboard itself,
//   after the user approved this site in the desktop app.
// * Nothing is persisted (no chrome.storage, no localStorage).
// * All text from the vault is rendered with textContent, never innerHTML.

const HOST = 'com.aegis_vault.bridge';

type CopyField = 'username' | 'password' | 'totp';

interface BridgeMatch {
  id: string;
  title: string;
  username: string;
  has_totp: boolean;
}

type BridgeResult =
  | { kind: 'pong'; version: number }
  | { kind: 'status'; locked: boolean }
  | { kind: 'matches'; matches: BridgeMatch[] }
  | { kind: 'copied'; clears_in_secs: number }
  | { kind: 'locked' };

type BridgeResponse = { status: 'ok'; result: BridgeResult } | { status: 'error'; code: string; message: string };

type HostRequest =
  | { type: 'PING' }
  | { type: 'STATUS' }
  | { type: 'LOCK' }
  | { type: 'LIST_MATCHES'; origin: string }
  | { type: 'COPY_FIELD'; origin: string; id: string; field: CopyField };

const content = document.getElementById('content') as HTMLElement;
const originEl = document.getElementById('origin') as HTMLElement;
const siteEl = document.getElementById('site') as HTMLElement;
const lockBtn = document.getElementById('lock') as HTMLButtonElement;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function show(...nodes: Node[]): void {
  content.replaceChildren(...nodes);
}

function message(text: string, kind: 'info' | 'error' | 'warn' | 'ok' = 'info'): HTMLParagraphElement {
  return el('p', `message ${kind === 'info' ? '' : kind}`.trim(), text);
}

async function send(request: HostRequest): Promise<BridgeResponse> {
  try {
    const response = (await chrome.runtime.sendNativeMessage(HOST, request)) as BridgeResponse | undefined;
    if (!response || typeof response !== 'object' || !('status' in response)) {
      return { status: 'error', code: 'internal', message: 'Unexpected reply from Aegis Vault.' };
    }
    return response;
  } catch {
    return {
      status: 'error',
      code: 'not_installed',
      message:
        'Could not reach Aegis Vault. Make sure the desktop app is running and the browser bridge is installed (scripts/install-native-host.sh on Linux, scripts\\install-native-host.ps1 on Windows).',
    };
  }
}

/** Returns the canonical origin of the active tab, or null if it is not eligible. */
async function activeOrigin(): Promise<string | null> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url) return null;
  let url: URL;
  try {
    url = new URL(tab.url);
  } catch {
    return null;
  }
  const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]';
  if (url.username || url.password) return null;
  if (url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) return url.origin;
  return null;
}

async function copy(origin: string, match: BridgeMatch, field: CopyField, button: HTMLButtonElement): Promise<void> {
  button.disabled = true;
  const label = button.textContent;
  button.textContent = 'Waiting…';
  const r = await send({ type: 'COPY_FIELD', origin, id: match.id, field });
  button.disabled = false;
  button.textContent = label;
  if (r.status === 'ok' && r.result.kind === 'copied') {
    const what = field === 'password' ? 'Password' : field === 'username' ? 'Username' : 'Code';
    show(message(`${what} copied. Paste it into the page – the clipboard clears in ${r.result.clears_in_secs}s.`, 'ok'));
    window.setTimeout(() => window.close(), 1500);
  } else if (r.status === 'error') {
    show(message(r.message, 'error'));
  }
}

function renderMatches(origin: string, matches: BridgeMatch[]): void {
  if (matches.length === 0) {
    show(message('No saved login matches this exact site.'), message('Add one in the Aegis Vault app with this website address.'));
    return;
  }
  const nodes = matches.map((m) => {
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
      b.addEventListener('click', () => void copy(origin, m, field, b));
      actions.append(b);
    }
    card.append(actions);
    return card;
  });
  show(...nodes);
}

async function main(): Promise<void> {
  const origin = await activeOrigin();
  if (!origin) {
    show(message('Aegis Vault only offers logins on secure (https) web pages.', 'warn'));
    return;
  }
  siteEl.hidden = false;
  originEl.textContent = origin;

  show(message('Contacting Aegis Vault…'));
  const status = await send({ type: 'STATUS' });
  if (status.status === 'error') {
    show(message(status.message, 'error'));
    return;
  }
  if (status.result.kind === 'status' && status.result.locked) {
    show(message('Your vault is locked.', 'warn'), message('Unlock it in the Aegis Vault desktop app, then open this popup again.'));
    return;
  }
  lockBtn.hidden = false;
  show(
    message('Waiting for approval in the Aegis Vault window…'),
    message('The first time you use a site after unlocking, confirm it in the desktop app. If this popup closes meanwhile, click the Aegis Vault button again after allowing.'),
  );
  const list = await send({ type: 'LIST_MATCHES', origin });
  if (list.status === 'ok' && list.result.kind === 'matches') {
    renderMatches(origin, list.result.matches);
  } else if (list.status === 'error') {
    show(message(list.message, list.code === 'denied' ? 'warn' : 'error'));
  }
}

lockBtn.addEventListener('click', () => {
  void send({ type: 'LOCK' }).then(() => {
    lockBtn.hidden = true;
    show(message('Vault locked.', 'ok'));
  });
});

void main();

export {};
