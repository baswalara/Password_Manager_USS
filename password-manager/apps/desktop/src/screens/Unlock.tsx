import { useEffect, useState } from 'react';

import { FingerprintIcon } from '../components/icons';
import { Banner, PasswordField, Spinner } from '../components/ui';
import { ApiError, api, errorMessage } from '../lib/api';
import { LOCK_REASON_MESSAGES, mmss } from '../lib/format';
import { useCountdown } from '../lib/hooks';
import type { AppStatus, DeviceUnlockInfo, LockReason, UnlockResult } from '../lib/types';
import { AuthLayout } from './AuthLayout';

export function Unlock({ status, reason, onUnlocked, onForgot }: { status: AppStatus; reason: LockReason | null; onUnlocked: (r: UnlockResult) => void; onForgot: () => void }) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retryAt, setRetryAt] = useState<number | null>(() => (status.retryAfterMs > 0 ? Date.now() + status.retryAfterMs : null));
  const [showBioInfo, setShowBioInfo] = useState(false);
  const [device, setDevice] = useState<DeviceUnlockInfo | null>(null);
  const [deviceBusy, setDeviceBusy] = useState(false);

  useEffect(() => {
    if (status.biometric.available) api.deviceUnlockInfo().then(setDevice).catch(() => undefined);
  }, [status.biometric.available]);

  const deviceSlot = device?.slots[0] ?? null;
  const deviceReady = status.biometric.available && deviceSlot !== null && !device?.passwordRequiredReason;

  async function unlockWithDevice() {
    if (!deviceSlot || deviceBusy) return;
    setDeviceBusy(true);
    setError(null);
    try {
      onUnlocked(await api.unlockWithDevice(deviceSlot.id));
    } catch (e) {
      setError(errorMessage(e));
      api.deviceUnlockInfo().then(setDevice).catch(() => undefined);
    } finally {
      setDeviceBusy(false);
    }
  }
  const wait = useCountdown(retryAt);
  const throttled = retryAt !== null && wait > 0;

  async function submit() {
    if (busy || throttled || !password) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.unlock(password);
      setPassword('');
      onUnlocked(r);
    } catch (e) {
      setError(errorMessage(e));
      if (e instanceof ApiError && e.dto.retryAfterMs && e.dto.retryAfterMs > 0) {
        setRetryAt(Date.now() + e.dto.retryAfterMs);
      }
      if (e instanceof ApiError && e.code === 'wrong_password') setPassword('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title="Vault locked"
      subtitle={reason ? LOCK_REASON_MESSAGES[reason] : 'Enter your master password to unlock.'}
      footer={
        <button type="button" className="hover:text-white" onClick={onForgot}>
          Forgot your master password? Use your recovery key
        </button>
      }
    >
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        {status.counterResetDetected ? (
          <Banner kind="warning" title="Unlock-attempt record was missing or damaged">
            As a precaution a short waiting period applies before you can unlock.
          </Banner>
        ) : null}
        <PasswordField label="Master password" value={password} onChange={setPassword} autoFocus disabled={busy} onEnter={() => void submit()} />
        {error ? <Banner kind="error">{error}</Banner> : null}
        <button type="submit" className="btn-primary w-full py-3" disabled={busy || throttled || !password}>
          {busy ? (
            <>
              <Spinner /> Unlocking…
            </>
          ) : throttled ? (
            `Try again in ${mmss(wait)}`
          ) : (
            'Unlock'
          )}
        </button>
        <div className="border-t border-neutral-800 pt-4">
          <button
            type="button"
            className="btn-ghost w-full text-neutral-400"
            disabled={!deviceReady || deviceBusy || busy}
            onClick={() => void unlockWithDevice()}
            aria-describedby="bio-reason"
          >
            {deviceBusy ? <Spinner /> : <FingerprintIcon />} {status.biometric.available ? `Unlock with ${status.biometric.reason}` : 'Unlock with biometrics'}
          </button>
          {status.biometric.available && device && !deviceSlot ? (
            <p id="bio-reason" className="mt-1 text-center text-xs text-neutral-500">
              Set it up in Settings after unlocking with your master password.
            </p>
          ) : null}
          {status.biometric.available && deviceSlot && device?.passwordRequiredReason ? (
            <p id="bio-reason" className="mt-1 text-center text-xs text-amber-300">
              {device.passwordRequiredReason}
            </p>
          ) : null}
          {!status.biometric.available ? (
            <p id="bio-reason" className="mt-1 text-center text-xs text-neutral-500">
              Not available on this system.{' '}
              <button type="button" className="underline hover:text-neutral-300" onClick={() => setShowBioInfo((v) => !v)}>
                {showBioInfo ? 'Hide details' : 'Why?'}
              </button>
            </p>
          ) : null}
          {showBioInfo ? <p className="mt-2 rounded-lg bg-neutral-950 p-3 text-xs leading-relaxed text-neutral-400">{status.biometric.reason}</p> : null}
        </div>
      </form>
    </AuthLayout>
  );
}
