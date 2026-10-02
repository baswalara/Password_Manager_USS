import { useState } from 'react';

import { Banner, ConfirmDialog } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import type { AppStatus } from '../lib/types';
import { AuthLayout } from './AuthLayout';

export function Damaged({ status, onResolved, onRestoreBackup }: { status: AppStatus; onResolved: () => void; onRestoreBackup: () => void }) {
  const [error, setError] = useState<string | null>(null);
  const [confirmStartOver, setConfirmStartOver] = useState(false);

  async function restorePrevious() {
    setError(null);
    try {
      await api.restorePreviousVersion();
      onResolved();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function startOver() {
    setConfirmStartOver(false);
    setError(null);
    try {
      await api.startOverDamaged();
      onResolved();
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  return (
    <AuthLayout title="Your vault file needs attention" subtitle="The vault file is damaged or was modified, so it was not opened. Nothing has been deleted.">
      <div className="space-y-3">
        {status.hasPreviousVersion ? (
          <button type="button" className="btn-primary w-full py-3" onClick={() => void restorePrevious()}>
            Restore the previous version
          </button>
        ) : null}
        <button type="button" className="btn-secondary w-full" onClick={onRestoreBackup}>
          Restore from an encrypted backup
        </button>
        <button type="button" className="btn-ghost w-full text-neutral-400" onClick={() => setConfirmStartOver(true)}>
          Start a new vault
        </button>
        {error ? <Banner kind="error">{error}</Banner> : null}
        <p className="pt-2 text-xs text-neutral-500">
          Aegis Vault checks the integrity of the whole file every time it opens. A single changed byte is enough to stop it from loading, which protects you from tampering.
        </p>
      </div>
      {confirmStartOver ? (
        <ConfirmDialog
          title="Start a new vault?"
          message="The damaged file will be moved aside (renamed), not deleted, and you can create a new empty vault. Your old entries will not be available in the new vault."
          confirmLabel="Start a new vault"
          danger
          onCancel={() => setConfirmStartOver(false)}
          onConfirm={() => void startOver()}
        />
      ) : null}
    </AuthLayout>
  );
}
