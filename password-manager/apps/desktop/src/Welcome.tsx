import React, { useState } from 'react';

export function Welcome({ onCreated }) {
  const [password, setPassword] = useState('');
  const [isRegisteringBiometric, setIsRegisteringBiometric] = useState(false);

  const registerBiometric = async () => {
    try {
      setIsRegisteringBiometric(true);
      const challenge = new Uint8Array(32);
      window.crypto.getRandomValues(challenge);
      const userId = new Uint8Array(16);
      window.crypto.getRandomValues(userId);

      await navigator.credentials.create({
        publicKey: {
          challenge,
          rp: { name: "Aegis Local Vault" },
          user: { id: userId, name: "localuser", displayName: "Local User" },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { userVerification: "required" },
          timeout: 60000,
          attestation: "none"
        }
      });
      onCreated();
    } catch (err) {
      console.error(err);
    } finally {
      setIsRegisteringBiometric(false);
    }
  };

  return (
    <div className="flex flex-col items-center justify-center h-screen">
      <h1 className="text-3xl font-bold mb-4">Create your encrypted vault</h1>
      <p className="text-neutral-400 mb-8 max-w-sm text-center">Your vault is protected locally by Argon2id & AEAD.</p>
      
      <div className="w-full max-w-sm flex flex-col gap-4">
        <input 
          type="password" 
          placeholder="Master Password"
          className="p-3 rounded bg-neutral-800 border border-neutral-700 focus:border-blue-500"
          value={password}
          onChange={e => setPassword(e.target.value)}
        />
        <button 
          onClick={onCreated}
          className="p-3 rounded bg-blue-600 hover:bg-blue-500 font-semibold transition-colors">
          Initialize Vault
        </button>
        <button 
          onClick={registerBiometric}
          className="p-3 rounded border border-blue-600 text-blue-500 hover:bg-blue-600/10 font-semibold transition-colors">
          {isRegisteringBiometric ? 'Waiting for OS Prompt...' : 'Register OS Biometric'}
        </button>
      </div>
    </div>
  );
}
