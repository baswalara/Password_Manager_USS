import { useState } from 'react';

import { SparkIcon } from '../components/icons';
import { StrengthMeter } from '../components/StrengthMeter';
import { Banner, PasswordField, Spinner } from '../components/ui';
import { ApiError, api, errorMessage } from '../lib/api';
import { AuthLayout } from './AuthLayout';

const CONTEXT = ['aegis', 'vault'];

export function CreateVault({ onCreated, onBack }: { onCreated: (recoveryKey: string) => void; onBack: () => void }) {
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [suggested, setSuggested] = useState(false);

  const mismatch = confirm.length > 0 && confirm !== password;
  const tooShort = password.length > 0 && password.length < 12;

  async function suggest() {
    try {
      const g = await api.generatePassphrase({ words: 5, separator: 'hyphen', capitalize: true, include_number: true });
      setPassword(g.value);
      setConfirm('');
      setSuggested(true);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function submit() {
    if (busy) return;
    setError(null);
    if (password !== confirm) {
      setError('The two passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const { recoveryKey } = await api.createVault(password, confirm);
      setPassword('');
      setConfirm('');
      onCreated(recoveryKey);
    } catch (e) {
      setError(e instanceof ApiError && e.dto.strength?.warning ? `${e.message} ${e.dto.strength.warning}` : errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Create your encrypted vault"
      subtitle="Choose one strong master password. It is the key to everything – it cannot be reset by anyone, including us."
      footer={
        <button type="button" className="text-neutral-400 hover:text-white" onClick={onBack} disabled={busy}>
          ← Back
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
          <PasswordField
            label="Master password"
            value={password}
            onChange={(v) => {
              setPassword(v);
              setSuggested(false);
            }}
            autoFocus
            placeholder="At least 12 characters – a passphrase works best"
            error={tooShort ? 'Use at least 12 characters.' : null}
          />
          <StrengthMeter password={password} context={CONTEXT} />
          <button type="button" className="mt-2 inline-flex items-center gap-1.5 text-xs font-medium text-accent-300 hover:text-accent-200" onClick={() => void suggest()}>
            <SparkIcon className="h-3.5 w-3.5" /> Suggest a strong passphrase
          </button>
          {suggested ? <p className="mt-1 text-xs text-neutral-400">Write this passphrase down or memorise it, then type it again below.</p> : null}
        </div>
        <PasswordField label="Confirm master password" value={confirm} onChange={setConfirm} error={mismatch ? 'The passwords do not match yet.' : null} onEnter={() => void submit()} />
        {error ? <Banner kind="error">{error}</Banner> : null}
        <button type="submit" className="btn-primary w-full py-3" disabled={busy || !password || !confirm || mismatch}>
          {busy ? (
            <>
              <Spinner /> Creating your vault…
            </>
          ) : (
            'Create vault'
          )}
        </button>
        <p className="text-center text-xs text-neutral-500">Next you will receive a one-time recovery key.</p>
      </form>
    </AuthLayout>
  );
}
