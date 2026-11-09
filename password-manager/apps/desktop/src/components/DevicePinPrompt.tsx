import { useEffect, useState } from 'react';

import { api, events } from '../lib/api';
import type { DevicePinRequest } from '../lib/types';
import { Banner, Modal, PasswordField } from './ui';

/**
 * PIN prompt for a security key (FIDO2). Shown on top of any screen when the
 * Rust core asks for the key's PIN; the PIN goes straight back to the core
 * and is not kept by the UI.
 */
export function DevicePinPrompt() {
  const [request, setRequest] = useState<DevicePinRequest | null>(null);
  const [pin, setPin] = useState('');

  useEffect(() => {
    const off = events.onDevicePinRequest((r) => {
      setPin('');
      setRequest(r);
    });
    return () => {
      void off.then((u) => u());
    };
  }, []);

  if (!request) return null;

  function answer(value: string | null) {
    if (!request) return;
    void api.respondDevicePin(request.requestId, value);
    setPin('');
    setRequest(null);
  }

  return (
    <Modal
      title="Security key PIN"
      onClose={() => answer(null)}
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={() => answer(null)} data-autofocus>
            Cancel
          </button>
          <button type="button" className="btn-primary" disabled={!pin} onClick={() => answer(pin)}>
            Continue
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <PasswordField label="PIN of your security key" value={pin} onChange={setPin} autoFocus maxLength={63} onEnter={() => pin && answer(pin)} />
        {request.retry ? (
          <Banner kind="error">
            Wrong PIN.{request.attemptsLeft !== null ? ` ${request.attemptsLeft} attempts left before the key locks.` : ''}
          </Banner>
        ) : (
          <Banner kind="info">Then touch the key when it blinks.</Banner>
        )}
      </div>
    </Modal>
  );
}
