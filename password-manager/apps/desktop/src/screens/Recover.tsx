import { useState } from 'react';

import { StrengthMeter } from '../components/StrengthMeter';
import { Banner, PasswordField, Spinner } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { AuthLayout } from './AuthLayout';

/** Formats free-form input into XXXX-XXXX-… groups as the user types. */
function formatKey(input: string): string {
  const chars = input.toUpperCase().replace(/[^0-9A-Z]/g, '').slice(0, 36);
  return chars.match(/.{1,4}/g)?.join('-') ?? '';
}

export function Recover({ onRecovered, onBack }: { onRecovered: (newRecoveryKey: string) => void; onBack: () => void }) {
  const [key, setKey] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.recover(key, password, confirm);
      setKey('');
      setPassword('');
      setConfirm('');
      onRecovered(r.recoveryKey);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Recover your vault"
      subtitle="Enter the recovery key you saved when you created the vault, then choose a new master password."
      footer={
        <button type="button" className="hover:text-white" onClick={onBack} disabled={busy}>
          ← Back to unlock
        </button>
      }
    >
      <form
        className="space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div>
          <label className="label" htmlFor="rk">
            Recovery key
          </label>
          <input
            id="rk"
            className="field font-mono tracking-wider"
            value={key}
            onChange={(e) => setKey(formatKey(e.target.value))}
            placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
            autoComplete="off"
            spellCheck={false}
            autoFocus
          />
          <p className="mt-1.5 text-xs text-neutral-500">Typos are detected automatically, so a mistyped key will not count as a failed attempt.</p>
        </div>
        <div>
          <PasswordField label="New master password" value={password} onChange={setPassword} />
          <StrengthMeter password={password} context={['aegis', 'vault']} />
        </div>
        <PasswordField label="Confirm new master password" value={confirm} onChange={setConfirm} onEnter={() => void submit()} error={confirm && confirm !== password ? 'The passwords do not match yet.' : null} />
        {error ? <Banner kind="error">{error}</Banner> : null}
        <button type="submit" className="btn-primary w-full py-3" disabled={busy || key.replace(/-/g, '').length !== 36 || !password || password !== confirm}>
          {busy ? (
            <>
              <Spinner /> Recovering…
            </>
          ) : (
            'Recover vault'
          )}
        </button>
        <p className="text-center text-xs text-neutral-500">For your safety, a new recovery key is issued after recovery.</p>
      </form>
    </AuthLayout>
  );
}
