import { useCallback, useEffect, useState } from 'react';

import { DevicePinPrompt } from './components/DevicePinPrompt';
import { Banner, Spinner } from './components/ui';
import { api, errorMessage, events, onLockedError } from './lib/api';
import type { AppStatus, LockReason, UnlockResult } from './lib/types';
import { CreateVault } from './screens/CreateVault';
import { Damaged } from './screens/Damaged';
import { RecoveryKeyScreen } from './screens/RecoveryKeyScreen';
import { Recover } from './screens/Recover';
import { RestoreBackup } from './screens/RestoreBackup';
import { Unlock } from './screens/Unlock';
import { Welcome } from './screens/Welcome';
import { Shell } from './vault/Shell';

type Screen =
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'welcome' }
  | { kind: 'create' }
  | { kind: 'restore'; from: 'welcome' | 'damaged' }
  | { kind: 'recovery-key'; key: string; reason: 'created' | 'rotated' }
  | { kind: 'unlock'; status: AppStatus; reason: LockReason | null }
  | { kind: 'recover' }
  | { kind: 'damaged'; status: AppStatus }
  | { kind: 'vault'; unlockInfo: UnlockResult | null };

function screenFor(status: AppStatus, reason: LockReason | null): Screen {
  switch (status.state) {
    case 'no_vault':
      return { kind: 'welcome' };
    case 'locked':
      return { kind: 'unlock', status, reason };
    case 'damaged':
      return { kind: 'damaged', status };
    case 'unlocked':
      return { kind: 'vault', unlockInfo: null };
  }
}

/**
 * Top-level state machine. It only mirrors the Rust core's state: whenever
 * the core reports "locked" (event or error), all vault UI state is thrown
 * away by unmounting the vault tree.
 */
export function App() {
  const [screen, setScreen] = useState<Screen>({ kind: 'loading' });

  const refresh = useCallback(
    (reason: LockReason | null = null) =>
      api.status().then(
        (status) => setScreen(screenFor(status, reason)),
        (e: unknown) => setScreen({ kind: 'error', message: errorMessage(e) }),
      ),
    [],
  );

  useEffect(() => {
    void refresh();
    const unlisten = events.onVaultLocked((reason) => void refresh(reason));
    const off = onLockedError(() => void refresh('manual'));
    return () => {
      void unlisten.then((u) => u());
      off();
    };
  }, [refresh]);

  return (
    <>
      {renderScreen()}
      <DevicePinPrompt />
    </>
  );

  function renderScreen() {
    switch (screen.kind) {
      case 'loading':
        return (
          <div className="flex h-full items-center justify-center text-neutral-500">
            <Spinner className="h-6 w-6" />
          </div>
        );
      case 'error':
        return (
          <div className="flex h-full items-center justify-center p-8">
            <Banner kind="error">{screen.message}</Banner>
          </div>
        );
      case 'welcome':
        return <Welcome onCreate={() => setScreen({ kind: 'create' })} onRestore={() => setScreen({ kind: 'restore', from: 'welcome' })} />;
      case 'create':
        return <CreateVault onCreated={(key) => setScreen({ kind: 'recovery-key', key, reason: 'created' })} onBack={() => setScreen({ kind: 'welcome' })} />;
      case 'restore':
        return <RestoreBackup onRestored={(r) => setScreen({ kind: 'vault', unlockInfo: r })} onBack={() => void refresh()} />;
      case 'recovery-key':
        return <RecoveryKeyScreen recoveryKey={screen.key} reason={screen.reason} onDone={() => setScreen({ kind: 'vault', unlockInfo: null })} />;
      case 'unlock':
        return <Unlock status={screen.status} reason={screen.reason} onUnlocked={(r) => setScreen({ kind: 'vault', unlockInfo: r })} onForgot={() => setScreen({ kind: 'recover' })} />;
      case 'recover':
        return <Recover onRecovered={(key) => setScreen({ kind: 'recovery-key', key, reason: 'rotated' })} onBack={() => void refresh()} />;
      case 'damaged':
        return <Damaged status={screen.status} onResolved={() => void refresh()} onRestoreBackup={() => setScreen({ kind: 'restore', from: 'damaged' })} />;
      case 'vault':
        return <Shell unlockInfo={screen.unlockInfo} onLock={() => void refresh('manual')} onRecoveryKey={(key) => setScreen({ kind: 'recovery-key', key, reason: 'rotated' })} />;
    }
  }
}
