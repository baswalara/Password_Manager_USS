import React, { useState } from 'react';

export function Vault({ onLock }) {
  const [credentials, setCredentials] = useState([
    { id: '1', title: 'Example Bank', username: 'user@bank.com', password: 'password123' },
  ]);
  const [search, setSearch] = useState('');
  const [copiedId, setCopiedId] = useState(null);
  
  const [isAdding, setIsAdding] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const handleCopy = (text, id) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const submitAdd = (e) => {
    e.preventDefault();
    if (!newTitle) return;
    setCredentials([...credentials, { id: Date.now().toString(), title: newTitle, username: newUsername, password: newPassword }]);
    setIsAdding(false);
    setNewTitle(''); setNewUsername(''); setNewPassword('');
  };

  const filtered = credentials.filter(c => c.title.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="flex flex-col h-screen bg-neutral-900 text-white font-sans relative">
      {isAdding && (
        <div className="absolute inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-neutral-800 p-6 rounded-xl w-full max-w-md border border-neutral-700">
            <h2 className="text-xl font-bold mb-4">Add Credential</h2>
            <form onSubmit={submitAdd} className="flex flex-col gap-4">
              <input autoFocus type="text" value={newTitle} onChange={e => setNewTitle(e.target.value)} className="w-full p-2.5 rounded bg-neutral-900 border border-neutral-700" placeholder="Title" required />
              <input type="text" value={newUsername} onChange={e => setNewUsername(e.target.value)} className="w-full p-2.5 rounded bg-neutral-900 border border-neutral-700" placeholder="Username" />
              <input type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)} className="w-full p-2.5 rounded bg-neutral-900 border border-neutral-700" placeholder="Password" />
              <div className="flex justify-end gap-3 mt-4">
                <button type="button" onClick={() => setIsAdding(false)} className="px-4 py-2 rounded bg-neutral-700 hover:bg-neutral-600">Cancel</button>
                <button type="submit" className="px-4 py-2 rounded bg-blue-600 hover:bg-blue-500 font-semibold">Save</button>
              </div>
            </form>
          </div>
        </div>
      )}

      <header className="flex justify-between items-center p-4 border-b border-neutral-800">
        <h1 className="text-xl font-bold">Aegis Vault</h1>
        <button onClick={onLock} className="px-4 py-2 bg-neutral-800 hover:bg-neutral-700 rounded text-sm">Lock Vault</button>
      </header>
      
      <main className="flex-1 p-8 flex flex-col items-center">
        <div className="w-full max-w-2xl">
          <div className="flex gap-4 mb-6">
            <input type="text" placeholder="Search credentials..." className="flex-1 p-3 rounded bg-neutral-800 border border-neutral-700 focus:border-blue-500" value={search} onChange={(e) => setSearch(e.target.value)} />
            <button onClick={() => setIsAdding(true)} className="px-6 py-3 rounded bg-blue-600 hover:bg-blue-500 font-semibold">+ Add</button>
          </div>
          <div className="flex flex-col gap-3">
            {filtered.map(cred => (
              <div key={cred.id} className="p-4 rounded-lg bg-neutral-800 border border-neutral-700 flex justify-between items-center">
                <div>
                  <h3 className="font-semibold text-lg">{cred.title}</h3>
                  <p className="text-neutral-400 text-sm">{cred.username}</p>
                </div>
                <div className="flex gap-2">
                  <button onClick={() => handleCopy(cred.username, `${cred.id}-user`)} className="px-3 py-1.5 rounded bg-neutral-700 hover:bg-neutral-600 text-sm w-24">
                    {copiedId === `${cred.id}-user` ? 'Copied!' : 'Copy User'}
                  </button>
                  <button onClick={() => handleCopy(cred.password, `${cred.id}-pass`)} className="px-3 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-sm w-24">
                    {copiedId === `${cred.id}-pass` ? 'Copied!' : 'Copy Pass'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </main>
    </div>
  );
}
