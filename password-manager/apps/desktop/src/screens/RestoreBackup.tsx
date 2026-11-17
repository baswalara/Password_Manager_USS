import { useState } from 'react';

import { UploadIcon } from '../components/icons';
import { Banner, PasswordField, Spinner } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import type { UnlockResult } from '../lib/types';
import { AuthLayout } from './AuthLayout';

export function RestoreBackup({ onRestored, onBack }: { onRestored: (r: UnlockResult) => void; onBack: () => void }) {
  const [fileName, setFileName] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function choose() {
    setError(null);
    try {
      const name = await api.selectBackupFile();
      if (name) setFileName(name);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function restore() {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.restoreBackup(password);
      setPassword('');
      onRestored(r);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Restore from backup"
      subtitle="Backups are encrypted copies of your vault. You need the master password that was in use when the backup was made."
      footer={
        <button type="button" className="hover:text-white" onClick={onBack} disabled={busy}>
          ← Back
        </button>
      }
    >
      <div className="space-y-5">
        <button type="button" className="btn-secondary w-full" onClick={() => void choose()}>
          <UploadIcon /> {fileName ? 'Choose a different file' : 'Choose backup file (.aegisbackup)'}
        </button>
        {fileName ? (
          <>
            <p className="truncate rounded-lg bg-neutral-950 px-3 py-2 font-mono text-xs text-neutral-300">{fileName}</p>
            <PasswordField label="Master password of the backup" value={password} onChange={setPassword} autoFocus onEnter={() => void restore()} />
            <button type="button" className="btn-primary w-full py-3" disabled={busy || !password} onClick={() => void restore()}>
              {busy ? (
                <>
                  <Spinner /> Verifying and restoring…
                </>
              ) : (
                'Restore vault'
              )}
            </button>
          </>
        ) : null}
        {error ? <Banner kind="error">{error}</Banner> : null}
      </div>
    </AuthLayout>
  );
}
