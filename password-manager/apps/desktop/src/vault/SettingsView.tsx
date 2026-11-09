import { useCallback, useEffect, useState } from 'react';
import type { ReactNode } from 'react';

import { DownloadIcon, FingerprintIcon, GlobeIcon, KeyIcon, LockIcon, ShieldIcon, UploadIcon } from '../components/icons';
import { StrengthMeter } from '../components/StrengthMeter';
import { Banner, Modal, PasswordField, SelectField, Spinner, TextField, Toggle, useToast } from '../components/ui';
import { ApiError, api, errorMessage } from '../lib/api';
import type { AppStatus, BridgeInfo, DeviceSlotDto, SettingsDto } from '../lib/types';
import { ImportCsvDialog } from './ImportCsvDialog';

function Card({ icon, title, description, children }: { icon: ReactNode; title: string; description?: string; children: ReactNode }) {
  return (
    <section className="card p-6">
      <div className="flex items-center gap-3">
        <span className="text-accent-300">{icon}</span>
        <h2 className="text-base font-semibold">{title}</h2>
      </div>
      {description ? <p className="mt-1 text-sm text-neutral-400">{description}</p> : null}
      <div className="mt-4">{children}</div>
    </section>
  );
}

const AUTO_LOCK = [60, 120, 300, 600, 900, 1800, 3600].map((s) => ({ value: s, label: s < 3600 ? `${s / 60} minute${s === 60 ? '' : 's'}` : '1 hour' }));
const CLIPBOARD = [10, 20, 30, 60, 90].map((s) => ({ value: s, label: `${s} seconds` }));

export function SettingsView({ settings, onSettings, onRecoveryKey }: { settings: SettingsDto | null; onSettings: (s: SettingsDto) => void; onRecoveryKey: (key: string) => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [bridge, setBridge] = useState<BridgeInfo | null>(null);
  const [dialog, setDialog] = useState<'password' | 'recovery' | 'csv' | 'merge' | null>(null);
  const [exporting, setExporting] = useState(false);
  /** A protection-weakening change waiting for the master password. */
  const [needsPassword, setNeedsPassword] = useState<SettingsDto | null>(null);

  useEffect(() => {
    api.status().then(setStatus).catch(() => undefined);
    api.bridgeInfo().then(setBridge).catch(() => undefined);
  }, []);

  async function apply(next: SettingsDto, currentPassword: string | null) {
    const updated = await api.updateSettings(next, currentPassword);
    onSettings(updated);
    api.bridgeInfo().then(setBridge).catch(() => undefined);
  }

  async function save(patch: Partial<SettingsDto>) {
    if (!settings) return;
    const next = { ...settings, ...patch };
    try {
      await apply(next, null);
    } catch (e) {
      if (e instanceof ApiError && e.dto.code === 'password_required') {
        setNeedsPassword(next);
      } else {
        toast(errorMessage(e), 'error');
      }
    }
  }

  async function exportBackup() {
    setExporting(true);
    try {
      if (await api.exportBackup()) toast('Encrypted backup saved', 'success');
    } catch (e) {
      toast(errorMessage(e), 'error');
    } finally {
      setExporting(false);
    }
  }

  if (!settings) return <div className="flex h-full items-center justify-center"><Spinner /></div>;

  return (
    <div className="mx-auto max-w-3xl space-y-5 p-8">
      <h1 className="text-2xl font-bold">Settings</h1>

      <Card icon={<LockIcon className="h-5 w-5" />} title="Locking & clipboard" description="Enforced by the Rust core, even if this window is frozen or hidden.">
        <div className="grid grid-cols-2 gap-4">
          <SelectField<number> label="Lock after inactivity" value={settings.autoLockSecs} options={AUTO_LOCK} onChange={(v) => void save({ autoLockSecs: v })} />
          <SelectField<number> label="Clear copied secrets after" value={settings.clipboardClearSecs} options={CLIPBOARD} onChange={(v) => void save({ clipboardClearSecs: v })} />
        </div>
        <div className="mt-2 divide-y divide-neutral-800">
          <Toggle label="Lock when my screen locks" description="Also locks when the computer sleeps or hibernates (always on)." checked={settings.lockOnScreenLock} onChange={(v) => void save({ lockOnScreenLock: v })} />
          <Toggle label="Lock when the window is minimized" checked={settings.lockOnMinimize} onChange={(v) => void save({ lockOnMinimize: v })} />
        </div>
        <p className="mt-3 text-xs text-neutral-500">Copied passwords are marked as sensitive so clipboard-history tools skip them, and are cleared only if they are still on the clipboard.</p>
      </Card>

      <Card icon={<KeyIcon className="h-5 w-5" />} title="Master password & recovery key">
        <div className="flex flex-wrap gap-3">
          <button type="button" className="btn-secondary" onClick={() => setDialog('password')}>
            Change master password
          </button>
          <button type="button" className="btn-secondary" onClick={() => setDialog('recovery')}>
            Create a new recovery key
          </button>
        </div>
        <p className="mt-3 text-xs text-neutral-500">
          Both actions re-encrypt the vault with a brand-new key. Old copies of the vault, old backups and the old recovery key can then no longer open your current data.
        </p>
      </Card>

      <Card icon={<DownloadIcon className="h-5 w-5" />} title="Backup & import">
        <div className="flex flex-wrap gap-3">
          <button type="button" className="btn-secondary" onClick={() => void exportBackup()} disabled={exporting}>
            {exporting ? <Spinner /> : <DownloadIcon />} Export encrypted backup
          </button>
          <button type="button" className="btn-secondary" onClick={() => setDialog('csv')}>
            <UploadIcon /> Import from browser (CSV)
          </button>
          <button type="button" className="btn-secondary" onClick={() => setDialog('merge')}>
            <UploadIcon /> Import from an Aegis backup
          </button>
        </div>
        <p className="mt-3 text-xs text-neutral-500">Backups are encrypted copies of your vault and open with the master password in use when they were made. Keep one on a USB drive.</p>
      </Card>

      <Card icon={<GlobeIcon className="h-5 w-5" />} title="Browser extension" description="Lets the Aegis Vault extension for Chrome/Chromium/Brave copy logins for the site you are on. Your vault never leaves this app.">
        {bridge && !bridge.supported ? (
          <Banner kind="info">The browser extension bridge is available on Linux and Windows only in this version.</Banner>
        ) : (
          <>
            <Toggle
              label="Allow the browser extension"
              description="Off by default. Each website must still be approved here, once per unlock."
              checked={settings.extensionBridgeEnabled}
              onChange={(v) => void save({ extensionBridgeEnabled: v })}
            />
            {bridge ? (
              <div className="mt-3 space-y-2 rounded-lg bg-neutral-950 p-4 text-xs text-neutral-400">
                <p>
                  Status:{' '}
                  {bridge.running ? <span className="text-emerald-300">listening (only while unlocked)</span> : <span className="text-neutral-300">not listening</span>} · Native host{' '}
                  {bridge.hostInstalled ? <span className="text-emerald-300">installed</span> : <span className="text-amber-300">not installed</span>}
                </p>
                {!bridge.hostInstalled ? (
                  <p>
                    To set up: run <code className="selectable rounded-sm bg-neutral-800 px-1.5 py-0.5 text-neutral-200">./scripts/install-native-host.sh</code> from the project folder, then load <code className="rounded-sm bg-neutral-800 px-1.5 py-0.5 text-neutral-200">apps/extension/dist</code> as an unpacked extension.
                  </p>
                ) : null}
                <p>
                  Extension ID: <code className="selectable text-neutral-300">{bridge.extensionId}</code>
                </p>
              </div>
            ) : null}
          </>
        )}
      </Card>

      <Card icon={<FingerprintIcon className="h-5 w-5" />} title="Biometric unlock">
        {status?.biometric.available ? (
          <DeviceUnlockSection provider={status.biometric.reason} />
        ) : (
          <>
            <p className="text-sm text-neutral-300">Not available on this system.</p>
            {status ? <p className="mt-2 text-xs leading-relaxed text-neutral-500">{status.biometric.reason}</p> : null}
          </>
        )}
      </Card>

      <Card icon={<ShieldIcon className="h-5 w-5" />} title="How your vault is protected">
        <ul className="space-y-1.5 text-sm text-neutral-400">
          <li>• Master password stretched with Argon2id (256 MiB memory, 3 passes) – never stored.</li>
          <li>• Vault encrypted with XChaCha20-Poly1305; every byte of the file is integrity-checked.</li>
          <li>• Separate random vault key, wrapped by your password and by your recovery key.</li>
          <li>• Throttling after repeated wrong passwords, enforced in the Rust core.</li>
          <li>
            • Memory protection against other programs:{' '}
            {bridge?.processHardened ? <span className="text-emerald-300">active</span> : <span className="text-neutral-300">not available on this platform</span>}
          </li>
          <li>
            • Vault keys locked in RAM (never written to swap):{' '}
            {bridge?.keysMemoryLocked ? <span className="text-emerald-300">active</span> : <span className="text-neutral-300">not available (system limit)</span>}
          </li>
        </ul>
        {bridge && bridge.environmentWarnings.length > 0 ? (
          <div className="mt-4 space-y-2">
            <p className="text-sm font-medium text-amber-300">This computer weakens some of these protections:</p>
            {bridge.environmentWarnings.map((w) => (
              <Banner key={w} kind="warning">
                {w}
              </Banner>
            ))}
          </div>
        ) : null}
      </Card>

      {dialog === 'password' ? <ChangePasswordDialog onClose={() => setDialog(null)} onDone={onRecoveryKey} /> : null}
      {dialog === 'recovery' ? <NewRecoveryKeyDialog onClose={() => setDialog(null)} onDone={onRecoveryKey} /> : null}
      {dialog === 'csv' ? <ImportCsvDialog onClose={() => setDialog(null)} /> : null}
      {dialog === 'merge' ? <MergeBackupDialog onClose={() => setDialog(null)} /> : null}
      {needsPassword ? (
        <ConfirmPasswordDialog
          title="Confirm this change"
          description="This change makes your vault easier to reach for someone at this computer (for example a longer auto-lock time or browser access). Enter your master password to confirm."
          confirmLabel="Save change"
          onClose={() => setNeedsPassword(null)}
          onConfirm={async (password) => {
            await apply(needsPassword, password);
            setNeedsPassword(null);
            toast('Settings saved', 'success');
          }}
        />
      ) : null}
    </div>
  );
}

/** Asks for the master password before a security-relevant action. */
function ConfirmPasswordDialog({
  title,
  description,
  confirmLabel,
  onClose,
  onConfirm,
}: {
  title: string;
  description: string;
  confirmLabel: string;
  onClose: () => void;
  onConfirm: (password: string) => Promise<void>;
}) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    if (busy || !password) return;
    setBusy(true);
    setError(null);
    try {
      await onConfirm(password);
      setPassword('');
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={title}
      onClose={onClose}
      dismissable={!busy}
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={() => void submit()} disabled={busy || !password}>
            {busy ? <Spinner /> : null} {confirmLabel}
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-sm text-neutral-300">{description}</p>
        <PasswordField label="Master password" value={password} onChange={setPassword} autoFocus onEnter={() => void submit()} />
        {error ? <Banner kind="error">{error}</Banner> : null}
      </div>
    </Modal>
  );
}

function ChangePasswordDialog({ onClose, onDone }: { onClose: () => void; onDone: (key: string) => void }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.changeMasterPassword(current, next, confirm);
      onDone(r.recoveryKey);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Change master password"
      onClose={onClose}
      dismissable={!busy}
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={() => void submit()} disabled={busy || !current || !next || next !== confirm}>
            {busy ? <Spinner /> : null} Change password
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <PasswordField label="Current master password" value={current} onChange={setCurrent} autoFocus />
        <div>
          <PasswordField label="New master password" value={next} onChange={setNext} />
          <StrengthMeter password={next} context={['aegis', 'vault']} />
        </div>
        <PasswordField label="Confirm new master password" value={confirm} onChange={setConfirm} onEnter={() => void submit()} error={confirm && confirm !== next ? 'The passwords do not match yet.' : null} />
        <Banner kind="info">You will receive a new recovery key. The old one stops working.</Banner>
        {error ? <Banner kind="error">{error}</Banner> : null}
      </div>
    </Modal>
  );
}

function NewRecoveryKeyDialog({ onClose, onDone }: { onClose: () => void; onDone: (key: string) => void }) {
  const [current, setCurrent] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.regenerateRecoveryKey(current);
      onDone(r.recoveryKey);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Create a new recovery key"
      onClose={onClose}
      dismissable={!busy}
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={() => void submit()} disabled={busy || !current}>
            {busy ? <Spinner /> : null} Create new key
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-sm text-neutral-300">Use this if you lost your recovery key or think someone else may have seen it. The old key will stop working.</p>
        <PasswordField label="Master password" value={current} onChange={setCurrent} autoFocus onEnter={() => void submit()} />
        {error ? <Banner kind="error">{error}</Banner> : null}
      </div>
    </Modal>
  );
}

function MergeBackupDialog({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const [fileName, setFileName] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function choose() {
    try {
      const n = await api.selectBackupFile();
      if (n) setFileName(n);
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  async function merge() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.mergeBackup(password);
      toast(`Imported ${r.added} login${r.added === 1 ? '' : 's'}${r.skippedDuplicates ? `, skipped ${r.skippedDuplicates} already in your vault` : ''}`, 'success');
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title="Import from an Aegis backup"
      onClose={onClose}
      dismissable={!busy}
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={() => void merge()} disabled={busy || !fileName || !password}>
            {busy ? <Spinner /> : null} Import
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-sm text-neutral-300">Adds the logins from a backup to your current vault. Logins you already have are skipped.</p>
        <button type="button" className="btn-secondary w-full" onClick={() => void choose()}>
          <UploadIcon /> {fileName ?? 'Choose backup file'}
        </button>
        {fileName ? <PasswordField label="Master password of the backup" value={password} onChange={setPassword} onEnter={() => void merge()} /> : null}
        {error ? <Banner kind="error">{error}</Banner> : null}
      </div>
    </Modal>
  );
}

/** Biometric / security-key unlock: list, set up and remove device slots. */
function DeviceUnlockSection({ provider }: { provider: string }) {
  const toast = useToast();
  const [slots, setSlots] = useState<DeviceSlotDto[]>([]);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<DeviceSlotDto | null>(null);
  const reload = useCallback(() => {
    api
      .deviceUnlockInfo()
      .then((i) => setSlots(i.slots))
      .catch(() => undefined);
  }, []);
  useEffect(reload, [reload]);

  async function remove(slot: DeviceSlotDto, password: string) {
    await api.removeDeviceUnlock(slot.id, password);
    setRemoving(null);
    toast(`${slot.label} removed`, 'success');
    reload();
  }

  return (
    <div className="space-y-3 text-sm">
      <p className="text-neutral-300">
        Unlock with <strong>{provider}</strong> instead of typing your master password. The vault key is released only by the
        hardware after it has checked your face, fingerprint or PIN.
      </p>
      {slots.length > 0 ? (
        <ul className="divide-y divide-neutral-800 rounded-lg border border-neutral-800">
          {slots.map((s) => (
            <li key={s.id} className="flex items-center gap-3 px-3 py-2">
              <FingerprintIcon className="h-4 w-4 text-accent-300" />
              <span className="flex-1">{s.label}</span>
              <button type="button" className="btn-ghost px-2 py-1 text-xs text-red-300" onClick={() => setRemoving(s)}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      {slots.length < 4 ? (
        <button type="button" className="btn-secondary" onClick={() => setAdding(true)}>
          <FingerprintIcon /> Set up {provider}
        </button>
      ) : null}
      <p className="text-xs leading-relaxed text-neutral-500">
        Your master password is still required after every restart, at least every 72 hours, and after 3 failed attempts.
        Changing the master password or recovery key removes biometric unlock.
      </p>
      {removing ? (
        <ConfirmPasswordDialog
          title={`Remove ${removing.label}`}
          description="After removing it, this device can no longer unlock the vault. Enter your master password to confirm."
          confirmLabel="Remove"
          onClose={() => setRemoving(null)}
          onConfirm={(password) => remove(removing, password)}
        />
      ) : null}
      {adding ? (
        <AddDeviceDialog
          provider={provider}
          onClose={() => setAdding(false)}
          onDone={(slot) => {
            setAdding(false);
            toast(`${slot.label} set up`, 'success');
            reload();
          }}
        />
      ) : null}
    </div>
  );
}

function AddDeviceDialog({ provider, onClose, onDone }: { provider: string; onClose: () => void; onDone: (s: DeviceSlotDto) => void }) {
  const [label, setLabel] = useState(provider);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    if (busy || !password || !label.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const slot = await api.addDeviceUnlock(label.trim(), password);
      setPassword('');
      onDone(slot);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      title={`Set up ${provider}`}
      onClose={onClose}
      dismissable={!busy}
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={() => void submit()} disabled={busy || !password || !label.trim()}>
            {busy ? <Spinner /> : null} Set up
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <TextField label="Name" value={label} onChange={setLabel} maxLength={64} />
        <PasswordField label="Current master password" value={password} onChange={setPassword} autoFocus onEnter={() => void submit()} />
        <Banner kind="info">After you continue, {provider} asks you to confirm with your face, fingerprint or PIN.</Banner>
        {error ? <Banner kind="error">{error}</Banner> : null}
      </div>
    </Modal>
  );
}
