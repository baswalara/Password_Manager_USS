import { useState } from 'react';

import { CopyIcon } from '../components/icons';
import { Banner, useToast } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { AuthLayout } from './AuthLayout';

/**
 * Shows a newly issued recovery key exactly once. The user must confirm they
 * saved it by re-typing its last group, which catches "click through without
 * reading" behaviour seen in usability testing.
 */
export function RecoveryKeyScreen({ recoveryKey, onDone, reason }: { recoveryKey: string; onDone: () => void; reason: 'created' | 'rotated' }) {
  const toast = useToast();
  const [saved, setSaved] = useState(false);
  const [check, setCheck] = useState('');
  const groups = recoveryKey.split('-');
  const lastGroup = groups[groups.length - 1] ?? '';
  const checkOk = check.trim().toUpperCase() === lastGroup;

  async function copy() {
    try {
      const r = await api.copyRecoveryKey();
      toast(`Recovery key copied – the clipboard clears in ${r.clearsInSecs}s`, 'success');
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }

  async function finish() {
    try {
      await api.acknowledgeRecoveryKey();
    } finally {
      onDone();
    }
  }

  return (
    <AuthLayout
      title={reason === 'created' ? 'Save your recovery key' : 'Your new recovery key'}
      subtitle={
        reason === 'created'
          ? 'If you ever forget your master password, this key is the only way back into your vault.'
          : 'Your vault keys were rotated. The old recovery key no longer works – save this new one.'
      }
    >
      <div className="selectable grid grid-cols-3 gap-2 rounded-lg border border-accent-500/30 bg-neutral-950 p-4 font-mono text-lg tracking-wider text-white" aria-label="Recovery key">
        {groups.map((g, i) => (
          <span key={`${g}-${i}`} className="text-center">
            {g}
          </span>
        ))}
      </div>
      <div className="mt-3 flex justify-center">
        <button type="button" className="btn-ghost text-xs" onClick={() => void copy()}>
          <CopyIcon /> Copy (clipboard clears in 30 s)
        </button>
      </div>
      <div className="mt-4 space-y-3">
        <Banner kind="warning" title="Keep it offline and private">
          Write it on paper or store it in a safe place. Anyone with this key can open your vault. It will not be shown again.
        </Banner>
        <label className="flex items-start gap-3 text-sm text-neutral-300">
          <input type="checkbox" className="mt-1 h-4 w-4 accent-accent-500" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
          I have saved my recovery key somewhere safe.
        </label>
        {saved ? (
          <div>
            <label className="label" htmlFor="rk-check">
              To confirm, type the last group ({groups.length}th)
            </label>
            <input id="rk-check" className="field font-mono uppercase" value={check} maxLength={8} onChange={(e) => setCheck(e.target.value)} autoComplete="off" spellCheck={false} placeholder="XXXX" autoFocus />
          </div>
        ) : null}
        <button type="button" className="btn-primary w-full py-3" disabled={!saved || !checkOk} onClick={() => void finish()}>
          Continue to my vault
        </button>
      </div>
    </AuthLayout>
  );
}
