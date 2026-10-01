import React, { useState } from 'react';

export function Unlock({ onUnlock }) {
  const [isUnlocking, setIsUnlocking] = useState(false);

  const handleBiometricUnlock = async () => {
    try {
      setIsUnlocking(true);
      const challenge = new Uint8Array(32);
      window.crypto.getRandomValues(challenge);

      await navigator.credentials.get({
        publicKey: { challenge, userVerification: "required" }
      });
      onUnlock();
    } catch (err) {
      console.error(err);
    } finally {
      setIsUnlocking(false);
    }
  };

  return (
    <div className="flex flex-col items-center justify-center h-screen">
      <div className="w-full max-w-sm p-8 bg-neutral-800 rounded-xl border border-neutral-700 text-center">
        <h2 className="text-2xl font-bold mb-6">Vault Locked</h2>
        <input 
          type="password" 
          placeholder="Master Password"
          className="w-full p-3 mb-4 rounded bg-neutral-900 border border-neutral-700 focus:border-blue-500"
        />
        <button 
          onClick={onUnlock}
          className="w-full p-3 rounded bg-blue-600 hover:bg-blue-500 font-semibold transition-colors">
          Unlock
        </button>
        <button 
          onClick={handleBiometricUnlock}
          disabled={isUnlocking}
          className="mt-6 text-sm text-neutral-400 hover:text-white transition-colors">
          {isUnlocking ? 'Authenticating...' : 'Unlock with OS Biometric'}
        </button>
      </div>
    </div>
  );
}
