import React, { useState } from 'react';
import { Welcome } from './Welcome';
import { Unlock } from './Unlock';
import { Vault } from './Vault';

function App() {
  const [appState, setAppState] = useState('welcome');

  return (
    <>
      {appState === 'welcome' && <Welcome onCreated={() => setAppState('unlock')} />}
      {appState === 'unlock' && <Unlock onUnlock={() => setAppState('vault')} />}
      {appState === 'vault' && <Vault onLock={() => setAppState('unlock')} />}
    </>
  );
}

export default App;
