import { useCallback, useEffect, useState } from 'react';

import { ClockIcon, KeyIcon, LockIcon, SettingsIcon, ShieldIcon, SparkIcon } from '../components/icons';
import { Logo } from '../components/Logo';
import { Banner, useToast } from '../components/ui';
import { api, events } from '../lib/api';
import { mmss } from '../lib/format';
import { useActivityHeartbeat, useCountdown } from '../lib/hooks';
import type { BridgeApprovalRequest, SettingsDto, UnlockResult } from '../lib/types';
import { BridgeApprovalDialog } from './BridgeApprovalDialog';
import { GeneratorView } from './GeneratorView';
import { SecurityView } from './SecurityView';
import { SettingsView } from './SettingsView';
import { VaultView } from './VaultView';

export type Tab = 'vault' | 'generator' | 'security' | 'settings';

const NAV: { id: Tab; label: string; icon: typeof KeyIcon }[] = [
  { id: 'vault', label: 'Logins', icon: KeyIcon },
  { id: 'generator', label: 'Generator', icon: SparkIcon },
  { id: 'security', label: 'Security', icon: ShieldIcon },
  { id: 'settings', label: 'Settings', icon: SettingsIcon },
];

export function Shell({ unlockInfo, onLock, onRecoveryKey }: { unlockInfo: UnlockResult | null; onLock: () => void; onRecoveryKey: (key: string) => void }) {
  const toast = useToast();
  const [tab, setTab] = useState<Tab>('vault');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [settings, setSettings] = useState<SettingsDto | null>(null);
  const [clipboardDeadline, setClipboardDeadline] = useState<number | null>(null);
  const [requests, setRequests] = useState<BridgeApprovalRequest[]>([]);
  const [notice, setNotice] = useState<UnlockResult | null>(unlockInfo);
  const lastActivity = useActivityHeartbeat(true);
  const autoLockIn = useCountdown(settings ? lastActivity + settings.autoLockSecs * 1000 : null);
  const clipboardIn = useCountdown(clipboardDeadline);

  useEffect(() => {
    api.getSettings().then(setSettings).catch(() => undefined);
    api.pendingBridgeRequests().then(setRequests).catch(() => undefined);
    const unsubs = [
      events.onClipboardCleared(() => {
        setClipboardDeadline(null);
        toast('Clipboard cleared', 'info');
      }),
      events.onBridgeRequest((r) => setRequests((rs) => (rs.some((x) => x.requestId === r.requestId) ? rs : [...rs, r]))),
      events.onBridgeRequestClosed((id) => setRequests((rs) => rs.filter((r) => r.requestId !== id))),
    ];
    return () => {
      unsubs.forEach((p) => void p.then((un) => un()));
    };
  }, [toast]);

  const onCopied = useCallback(
    (what: string, clearsInSecs: number) => {
      setClipboardDeadline(Date.now() + clearsInSecs * 1000);
      toast(`${what} copied – clipboard clears in ${clearsInSecs}s`, 'success');
    },
    [toast],
  );

  const openCredential = useCallback((id: string) => {
    setSelectedId(id);
    setTab('vault');
  }, []);

  async function lockNow() {
    await api.lock().catch(() => undefined);
    onLock();
  }

  async function answer(req: BridgeApprovalRequest, allow: boolean) {
    setRequests((rs) => rs.filter((r) => r.requestId !== req.requestId));
    await api.respondBridgeRequest(req.requestId, allow).catch(() => undefined);
  }

  const firstRequest = requests[0];

  return (
    <div className="flex h-full">
      <aside className="flex w-[4.5rem] shrink-0 flex-col border-r border-neutral-800 bg-neutral-950 px-3 py-5 lg:w-60">
        <div className="mb-8 flex items-center gap-3 px-1 lg:px-2">
          <Logo size={34} />
          <div className="hidden lg:block">
            <p className="text-sm font-bold leading-tight">Aegis Vault</p>
            <p className="flex items-center gap-1 text-xs text-emerald-400">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" /> Unlocked
            </p>
          </div>
        </div>
        <nav className="flex flex-1 flex-col gap-1" aria-label="Main">
          {NAV.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              aria-current={tab === id ? 'page' : undefined}
              title={label}
              aria-label={label}
              className={`flex items-center justify-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors lg:justify-start ${tab === id ? 'bg-accent-600/20 text-white' : 'text-neutral-400 hover:bg-neutral-900 hover:text-white'}`}
            >
              <Icon className={`h-[18px] w-[18px] shrink-0 ${tab === id ? 'text-accent-300' : ''}`} /> <span className="hidden lg:inline">{label}</span>
            </button>
          ))}
        </nav>
        <div className="space-y-2 border-t border-neutral-800 pt-4">
          {clipboardDeadline && clipboardIn > 0 ? (
            <p className="flex items-center justify-center gap-2 text-xs text-amber-300 lg:justify-start lg:px-2" role="status" title={`Clipboard clears in ${clipboardIn}s`}>
              <ClockIcon className="h-3.5 w-3.5 shrink-0" /> <span className="hidden lg:inline">Clipboard clears in </span>
              {clipboardIn}s
            </p>
          ) : null}
          {settings ? (
            <p className="flex items-center justify-center gap-2 text-xs text-neutral-500 lg:justify-start lg:px-2" title="The vault locks itself after this period without activity">
              <LockIcon className="h-3.5 w-3.5 shrink-0" /> <span className="hidden lg:inline">Auto-lock in </span>
              {mmss(autoLockIn)}
            </p>
          ) : null}
          <button type="button" className="btn-secondary w-full px-0 lg:px-4" onClick={() => void lockNow()} title="Lock now" aria-label="Lock now">
            <LockIcon /> <span className="hidden lg:inline">Lock now</span>
          </button>
        </div>
      </aside>

      <main className="flex min-w-0 flex-1 flex-col">
        {notice && (notice.failedAttemptsSinceLastUnlock > 0 || notice.rollbackDetected) ? (
          <div className="space-y-2 border-b border-neutral-800 p-4">
            {notice.failedAttemptsSinceLastUnlock > 0 ? (
              <Banner kind="warning" title="Failed unlock attempts">
                There {notice.failedAttemptsSinceLastUnlock === 1 ? 'was 1 failed attempt' : `were ${notice.failedAttemptsSinceLastUnlock} failed attempts`} to unlock your vault since you last used it. If this wasn't you, consider changing your master password.{' '}
                <button type="button" className="underline" onClick={() => setNotice(null)}>
                  Dismiss
                </button>
              </Banner>
            ) : null}
            {notice.rollbackDetected ? (
              <Banner kind="warning" title="Older vault file detected">
                The vault file on disk is older than the last version you used on this computer. It may have been replaced with an old copy. Check that your recent changes are present.
              </Banner>
            ) : null}
          </div>
        ) : null}
        <div className="min-h-0 flex-1">
          {tab === 'vault' ? <VaultView selected={selectedId} onSelect={setSelectedId} onCopied={onCopied} /> : null}
          {tab === 'generator' ? <GeneratorView onCopied={onCopied} /> : null}
          {tab === 'security' ? <SecurityView onOpen={openCredential} /> : null}
          {tab === 'settings' ? <SettingsView settings={settings} onSettings={setSettings} onRecoveryKey={onRecoveryKey} /> : null}
        </div>
      </main>

      {firstRequest ? <BridgeApprovalDialog request={firstRequest} onAnswer={(allow) => void answer(firstRequest, allow)} /> : null}
    </div>
  );
}
