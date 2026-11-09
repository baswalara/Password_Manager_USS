import { useCallback, useEffect, useState } from 'react';
import type { ReactNode } from 'react';

import { AlertIcon, CopyIcon, EditIcon, ExternalIcon, EyeIcon, EyeOffIcon, StarIcon, TrashIcon } from '../components/icons';
import { Banner, ConfirmDialog, Spinner, useToast } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import { formatDate, relativeAge, strengthColor, strengthLabel, strengthText } from '../lib/format';
import { useAutoHide } from '../lib/hooks';
import type { CredentialDetail } from '../lib/types';

const REVEAL_MS = 20_000;

function Row({ label, children, actions }: { label: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="border-b border-neutral-800/70 py-3 last:border-0">
      <div className="text-[11px] font-medium uppercase tracking-wide text-neutral-500">{label}</div>
      <div className="mt-1 flex min-h-9 items-center gap-3">
        <div className="min-w-0 flex-1 text-sm">{children}</div>
        {actions ? <div className="flex shrink-0 items-center gap-1">{actions}</div> : null}
      </div>
    </div>
  );
}

export function CredentialDetailPane({ id, onEdit, onDeleted, onChanged, onCopied }: { id: string; onEdit: () => void; onDeleted: () => void; onChanged: () => void; onCopied: (what: string, secs: number) => void }) {
  const toast = useToast();
  const [detail, setDetail] = useState<CredentialDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState<string | null>(null);
  const [notes, setNotes] = useState<string | null>(null);
  const [totp, setTotp] = useState<{ code: string; expiresAt: number } | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [confirmDelete, setConfirmDelete] = useState(false);

  const hidePassword = useCallback(() => setPassword(null), []);
  const hideNotes = useCallback(() => setNotes(null), []);
  useAutoHide(password, hidePassword, REVEAL_MS);
  useAutoHide(notes, hideNotes, REVEAL_MS * 3);

  useEffect(() => {
    let cancelled = false;
    api
      .get(id)
      .then((d) => {
        if (!cancelled) setDetail(d);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(errorMessage(e));
      });
    return () => {
      cancelled = true;
    };
  }, [id]);

  // TOTP: fetch a code, refresh it when it expires.
  const hasTotp = detail?.hasTotp ?? false;
  const totpExpiresAt = totp?.expiresAt ?? 0;
  useEffect(() => {
    if (!hasTotp) return undefined;
    const delay = Math.max(0, totpExpiresAt - Date.now());
    const t = window.setTimeout(() => {
      api
        .reveal(id, 'totp')
        .then((r) => setTotp({ code: r.value, expiresAt: Date.now() + (r.expiresInSecs ?? 30) * 1000 }))
        .catch(() => setTotp(null));
    }, delay);
    return () => window.clearTimeout(t);
  }, [id, hasTotp, totpExpiresAt]);

  useEffect(() => {
    if (!hasTotp) return undefined;
    const t = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(t);
  }, [hasTotp]);

  async function copy(field: 'username' | 'password' | 'totp', what: string) {
    try {
      const r = await api.copy(id, field);
      onCopied(what, r.clearsInSecs);
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }

  async function toggleReveal(kind: 'password' | 'notes') {
    if (kind === 'password' && password !== null) return setPassword(null);
    if (kind === 'notes' && notes !== null) return setNotes(null);
    try {
      const r = await api.reveal(id, kind);
      if (kind === 'password') setPassword(r.value);
      else setNotes(r.value);
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }

  async function toggleFavorite() {
    if (!detail) return;
    try {
      await api.update(id, { title: detail.title, username: detail.username, password: null, url: detail.url, notes: null, tags: detail.tags, totp: null, favorite: !detail.favorite });
      setDetail({ ...detail, favorite: !detail.favorite });
      onChanged();
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }

  async function remove() {
    setConfirmDelete(false);
    try {
      await api.remove(id);
      toast('Login deleted', 'success');
      onDeleted();
    } catch (e) {
      toast(errorMessage(e), 'error');
    }
  }

  if (error) return <div className="p-8"><Banner kind="error">{error}</Banner></div>;
  if (!detail) return <div className="flex h-full items-center justify-center text-neutral-500"><Spinner /></div>;

  const strength = detail.strength;
  const totpRemaining = totp ? Math.max(0, Math.ceil((totp.expiresAt - now) / 1000)) : 0;
  const period = detail.totp?.period ?? 30;

  return (
    <div className="mx-auto max-w-3xl animate-fade-in p-6 lg:p-8">
      <div className="flex items-start gap-4">
        <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl bg-accent-600/20 text-2xl font-bold uppercase text-accent-200">{detail.title.slice(0, 1)}</div>
        <div className="min-w-0 flex-1">
          <h2 className="wrap-break-word text-2xl font-bold leading-tight">{detail.title}</h2>
          {detail.host ? <p className="mt-0.5 text-sm text-neutral-400">{detail.host}</p> : null}
          {detail.tags.length ? (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {detail.tags.map((t) => (
                <span key={t} className="chip">
                  {t}
                </span>
              ))}
            </div>
          ) : null}
        </div>
        <div className="flex shrink-0 gap-1">
          <button type="button" className="icon-btn" onClick={() => void toggleFavorite()} aria-label={detail.favorite ? 'Remove from favorites' : 'Add to favorites'} title="Favorite">
            <StarIcon filled={detail.favorite} className={`h-4 w-4 ${detail.favorite ? 'text-amber-300' : ''}`} />
          </button>
          <button type="button" className="icon-btn" onClick={onEdit} aria-label="Edit" title="Edit">
            <EditIcon />
          </button>
          <button type="button" className="icon-btn hover:text-red-400" onClick={() => setConfirmDelete(true)} aria-label="Delete" title="Delete">
            <TrashIcon />
          </button>
        </div>
      </div>

      {detail.reusedWith.length > 0 ? (
        <div className="mt-6">
          <Banner kind="warning" title="This password is reused">
            Also used by: {detail.reusedWith.join(', ')}. If one of these sites is breached, the others are at risk. Generate a new unique password.
          </Banner>
        </div>
      ) : null}

      <div className="card mt-6 px-5">
        <Row
          label="Username"
          actions={
            detail.username ? (
              <button type="button" className="icon-btn" onClick={() => void copy('username', 'Username')} aria-label="Copy username" title="Copy username">
                <CopyIcon />
              </button>
            ) : null
          }
        >
          <span className="selectable break-all">{detail.username || <span className="text-neutral-500">—</span>}</span>
        </Row>
        <Row
          label="Password"
          actions={
            detail.hasPassword ? (
              <>
                <button type="button" className="icon-btn" onClick={() => void toggleReveal('password')} aria-label={password !== null ? 'Hide password' : 'Show password'} title={password !== null ? 'Hide' : 'Show for 20 seconds'}>
                  {password !== null ? <EyeOffIcon /> : <EyeIcon />}
                </button>
                <button type="button" className="btn-primary px-3 py-1.5 text-xs" onClick={() => void copy('password', 'Password')}>
                  <CopyIcon className="h-3.5 w-3.5" /> Copy
                </button>
              </>
            ) : null
          }
        >
          {detail.hasPassword ? (
            password !== null ? (
              <span className="selectable break-all font-mono">{password}</span>
            ) : (
              <span className="font-mono tracking-widest text-neutral-400">••••••••••••</span>
            )
          ) : (
            <span className="text-neutral-500">No password saved</span>
          )}
        </Row>
        {detail.totp ? (
          <Row
            label="2FA code"
            actions={
              <button type="button" className="icon-btn" onClick={() => void copy('totp', 'Two-factor code')} aria-label="Copy two-factor code" title="Copy code">
                <CopyIcon />
              </button>
            }
          >
            <div className="flex items-center gap-3">
              <span className="font-mono text-lg tracking-[0.25em]">{totp ? `${totp.code.slice(0, Math.ceil(totp.code.length / 2))} ${totp.code.slice(Math.ceil(totp.code.length / 2))}` : '··· ···'}</span>
              <span className="relative h-5 w-5" title={`${totpRemaining}s left`}>
                <svg viewBox="0 0 20 20" className="h-5 w-5 -rotate-90">
                  <circle cx="10" cy="10" r="8" fill="none" stroke="#262626" strokeWidth="3" />
                  <circle cx="10" cy="10" r="8" fill="none" stroke={totpRemaining <= 5 ? '#f87171' : '#818cf8'} strokeWidth="3" strokeDasharray={`${(totpRemaining / period) * 50.3} 50.3`} />
                </svg>
              </span>
              <span className="text-xs text-neutral-500">{detail.totp.issuer || detail.totp.account}</span>
            </div>
          </Row>
        ) : null}
        <Row
          label="Website"
          actions={
            detail.url ? (
              <button type="button" className="icon-btn" onClick={() => void api.openUrl(id).catch((e: unknown) => toast(errorMessage(e), 'error'))} aria-label="Open website" title="Open in browser">
                <ExternalIcon />
              </button>
            ) : null
          }
        >
          <span className="selectable break-all text-neutral-300">{detail.url || <span className="text-neutral-500">—</span>}</span>
        </Row>
        {detail.hasNotes ? (
          <Row
            label="Notes"
            actions={
              <button type="button" className="icon-btn" onClick={() => void toggleReveal('notes')} aria-label={notes !== null ? 'Hide notes' : 'Show notes'}>
                {notes !== null ? <EyeOffIcon /> : <EyeIcon />}
              </button>
            }
          >
            {notes !== null ? <p className="selectable whitespace-pre-wrap wrap-break-word text-neutral-200">{notes}</p> : <span className="text-neutral-500">Hidden – secure notes are shown on request</span>}
          </Row>
        ) : null}
      </div>

      {strength ? (
        <div className="card mt-6 p-5">
          <div className="flex items-center justify-between">
            <p className="text-sm font-semibold">Password health</p>
            <span className={`text-sm font-semibold ${strengthText(strength.score)}`}>{strengthLabel(strength.score)}</span>
          </div>
          <div className="mt-3 flex gap-1">
            {[0, 1, 2, 3, 4].map((i) => (
              <div key={i} className={`h-1.5 flex-1 rounded-full ${i <= strength.score ? strengthColor(strength.score) : 'bg-neutral-800'}`} />
            ))}
          </div>
          <p className="mt-3 text-xs text-neutral-400">
            Estimated offline cracking time: {strength.crackTime}. Last changed {relativeAge(detail.passwordChangedAt)}.
          </p>
          {strength.warning ? (
            <p className="mt-2 flex items-center gap-2 text-xs text-amber-300">
              <AlertIcon className="h-3.5 w-3.5" /> {strength.warning}
            </p>
          ) : null}
        </div>
      ) : null}

      <p className="mt-6 text-xs text-neutral-500">
        Created {formatDate(detail.createdAt)} · Updated {formatDate(detail.updatedAt)}
        {detail.passwordHistoryCount ? ` · ${detail.passwordHistoryCount} previous password${detail.passwordHistoryCount > 1 ? 's' : ''} kept` : ''}
      </p>

      {confirmDelete ? (
        <ConfirmDialog
          title="Delete this login?"
          message={
            <>
              <strong className="text-white">{detail.title}</strong> will be permanently removed from your vault. Encrypted backups you exported earlier still contain it.
            </>
          }
          confirmLabel="Delete login"
          danger
          onCancel={() => setConfirmDelete(false)}
          onConfirm={() => void remove()}
        />
      ) : null}
    </div>
  );
}
