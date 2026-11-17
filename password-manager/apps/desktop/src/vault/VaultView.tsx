import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import { KeyIcon, PlusIcon, SearchIcon, StarIcon } from '../components/icons';
import { Banner } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { strengthColor } from '../lib/format';
import type { CredentialSummary } from '../lib/types';
import { CredentialDetailPane } from './CredentialDetailPane';
import { CredentialForm } from './CredentialForm';

type Filter = 'all' | 'favorites' | 'attention';

export function VaultView({ selected, onSelect, onCopied }: { selected: string | null; onSelect: (id: string | null) => void; onCopied: (what: string, secs: number) => void }) {
  const [items, setItems] = useState<CredentialSummary[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [editing, setEditing] = useState<{ id: string | null } | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const setSelected = onSelect;

  const reload = useCallback(
    () =>
      api.list().then(
        (list) => {
          setItems(list);
          setError(null);
          setLoaded(true);
        },
        (e: unknown) => {
          setError(errorMessage(e));
          setLoaded(true);
        },
      ),
    [],
  );

  useEffect(() => {
    void reload();
  }, [reload]);

  // Keyboard shortcuts: Ctrl/Cmd+F search, Ctrl/Cmd+N new login.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey)) return;
      if (e.key.toLowerCase() === 'f') {
        e.preventDefault();
        searchRef.current?.focus();
      } else if (e.key.toLowerCase() === 'n') {
        e.preventDefault();
        setEditing({ id: null });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((c) => {
      if (filter === 'favorites' && !c.favorite) return false;
      if (filter === 'attention' && !(c.reused || (c.strengthScore !== null && c.strengthScore <= 2) || !c.hasPassword)) return false;
      if (!q) return true;
      return c.title.toLowerCase().includes(q) || c.username.toLowerCase().includes(q) || c.host.toLowerCase().includes(q) || c.tags.some((t) => t.toLowerCase().includes(q));
    });
  }, [items, query, filter]);

  const selectedId = selected && items.some((i) => i.id === selected) ? selected : (visible[0]?.id ?? null);

  return (
    <div className="flex h-full">
      <section className="flex w-72 shrink-0 flex-col border-r border-neutral-800 xl:w-[340px]">
        <div className="space-y-3 border-b border-neutral-800 p-4">
          <div className="flex gap-2">
            <div className="relative flex-1">
              <SearchIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-neutral-500" />
              <input
                ref={searchRef}
                className="field pl-9"
                placeholder="Search logins  (Ctrl+F)"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                autoFocus
                spellCheck={false}
                aria-label="Search logins"
              />
            </div>
            <button type="button" className="btn-primary px-3" onClick={() => setEditing({ id: null })} title="New login (Ctrl+N)" aria-label="New login">
              <PlusIcon />
            </button>
          </div>
          <div className="flex gap-1 text-xs" role="tablist">
            {(
              [
                ['all', `All (${items.length})`],
                ['favorites', 'Favorites'],
                ['attention', 'Needs attention'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={filter === id}
                onClick={() => setFilter(id)}
                className={`rounded-md px-2.5 py-1 font-medium ${filter === id ? 'bg-neutral-800 text-white' : 'text-neutral-400 hover:text-white'}`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <ul className="min-h-0 flex-1 overflow-y-auto p-2" aria-label="Logins">
          {error ? (
            <li className="p-2">
              <Banner kind="error">{error}</Banner>
            </li>
          ) : null}
          {loaded && items.length === 0 ? (
            <li className="flex flex-col items-center px-6 py-16 text-center">
              <KeyIcon className="h-10 w-10 text-neutral-600" />
              <p className="mt-4 font-medium">No logins yet</p>
              <p className="mt-1 text-sm text-neutral-400">Add your first login, or import from your browser in Settings.</p>
              <button type="button" className="btn-primary mt-5" onClick={() => setEditing({ id: null })}>
                <PlusIcon /> Add a login
              </button>
            </li>
          ) : null}
          {loaded && items.length > 0 && visible.length === 0 ? <li className="px-4 py-10 text-center text-sm text-neutral-500">No logins match your search.</li> : null}
          {visible.map((c) => (
            <li key={c.id}>
              <button
                type="button"
                onClick={() => setSelected(c.id)}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition-colors ${selectedId === c.id ? 'bg-accent-600/20' : 'hover:bg-neutral-900'}`}
                aria-current={selectedId === c.id ? 'true' : undefined}
              >
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-neutral-800 text-sm font-bold uppercase text-neutral-200">{c.title.slice(0, 1)}</div>
                <div className="min-w-0 flex-1">
                  <p className="flex items-center gap-1.5 truncate text-sm font-medium">
                    {c.title}
                    {c.favorite ? <StarIcon filled className="h-3 w-3 shrink-0 text-amber-300" /> : null}
                  </p>
                  <p className="truncate text-xs text-neutral-400">{c.username || c.host || '—'}</p>
                </div>
                {c.reused || (c.strengthScore !== null && c.strengthScore <= 2) ? (
                  <span className={`h-2 w-2 shrink-0 rounded-full ${c.reused ? 'bg-amber-400' : strengthColor(c.strengthScore)}`} title={c.reused ? 'Password reused' : 'Weak password'} />
                ) : null}
              </button>
            </li>
          ))}
        </ul>
      </section>
      <section className="min-w-0 flex-1 overflow-y-auto">
        {selectedId ? (
          <CredentialDetailPane
            key={selectedId}
            id={selectedId}
            onEdit={() => setEditing({ id: selectedId })}
            onDeleted={() => {
              setSelected(null);
              void reload();
            }}
            onChanged={() => void reload()}
            onCopied={onCopied}
          />
        ) : (
          <div className="flex h-full items-center justify-center text-sm text-neutral-500">{items.length ? 'Select a login' : ''}</div>
        )}
      </section>
      {editing ? (
        <CredentialForm
          id={editing.id}
          onClose={() => setEditing(null)}
          onSaved={(id) => {
            setEditing(null);
            setSelected(id);
            void reload();
          }}
        />
      ) : null}
    </div>
  );
}
