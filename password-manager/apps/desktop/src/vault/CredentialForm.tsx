import { useEffect, useState } from 'react';

import { SparkIcon, StarIcon } from '../components/icons';
import { StrengthMeter } from '../components/StrengthMeter';
import { Banner, Modal, PasswordField, Spinner, TextField } from '../components/ui';
import { ApiError, api, errorMessage } from '../lib/api';
import type { CredentialDetail } from '../lib/types';

/**
 * Add / edit form. On edit, secret fields are only fetched if the user asks
 * to change them, so opening "Edit" does not expose the password.
 */
export function CredentialForm({ id, onClose, onSaved }: { id: string | null; onClose: () => void; onSaved: (id: string) => void }) {
  const editing = id !== null;
  const [loaded, setLoaded] = useState<CredentialDetail | null>(null);
  const [title, setTitle] = useState('');
  const [username, setUsername] = useState('');
  const [url, setUrl] = useState('');
  const [password, setPassword] = useState('');
  const [changePassword, setChangePassword] = useState(!editing);
  const [notes, setNotes] = useState('');
  const [notesLoaded, setNotesLoaded] = useState(!editing);
  const [tags, setTags] = useState('');
  const [totp, setTotp] = useState('');
  const [totpMode, setTotpMode] = useState<'keep' | 'set' | 'remove'>(editing ? 'keep' : 'set');
  const [favorite, setFavorite] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; field?: string } | null>(null);

  useEffect(() => {
    if (!id) return;
    api
      .get(id)
      .then((d) => {
        setLoaded(d);
        setTitle(d.title);
        setUsername(d.username);
        setUrl(d.url);
        setTags(d.tags.join(', '));
        setFavorite(d.favorite);
        if (!d.hasNotes) setNotesLoaded(true);
        if (!d.hasTotp) setTotpMode('set');
      })
      .catch((e: unknown) => setError({ message: errorMessage(e) }));
  }, [id]);

  async function loadNotes() {
    if (!id) return;
    try {
      const r = await api.reveal(id, 'notes');
      setNotes(r.value);
      setNotesLoaded(true);
    } catch (e) {
      setError({ message: errorMessage(e) });
    }
  }

  async function generate() {
    try {
      const g = await api.generatePassword({ length: 20, lowercase: true, uppercase: true, digits: true, symbols: true, avoid_ambiguous: false });
      setPassword(g.value);
      setChangePassword(true);
    } catch (e) {
      setError({ message: errorMessage(e) });
    }
  }

  async function save() {
    if (busy) return;
    setBusy(true);
    setError(null);
    const input = {
      title,
      username,
      url,
      password: changePassword ? password : null,
      notes: notesLoaded ? notes : null,
      tags: tags.split(',').map((t) => t.trim()).filter(Boolean),
      totp: totpMode === 'keep' ? null : totpMode === 'remove' ? '' : totp.trim() ? totp : editing && loaded?.hasTotp ? null : '',
      favorite,
    };
    try {
      if (id) {
        await api.update(id, input);
        onSaved(id);
      } else {
        const newId = await api.add(input);
        onSaved(newId);
      }
      setPassword('');
      setNotes('');
      setTotp('');
    } catch (e) {
      setError({ message: errorMessage(e), field: e instanceof ApiError ? e.dto.field : undefined });
    } finally {
      setBusy(false);
    }
  }

  const fieldError = (name: string) => (error?.field === name ? error.message : null);

  return (
    <Modal
      title={editing ? 'Edit login' : 'New login'}
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={() => void save()} disabled={busy || !title.trim() || (editing && !loaded)}>
            {busy ? <Spinner /> : null} Save
          </button>
        </>
      }
    >
      <form
        className="grid grid-cols-2 gap-5"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <div className="col-span-2 flex items-end gap-3">
          <div className="flex-1">
            <TextField label="Name" value={title} onChange={setTitle} autoFocus placeholder="e.g. GitHub" maxLength={200} error={fieldError('title')} />
          </div>
          <button type="button" className={`icon-btn mb-0.5 h-11 w-11 ${favorite ? 'text-amber-300' : ''}`} onClick={() => setFavorite((f) => !f)} aria-pressed={favorite} aria-label="Favorite" title="Favorite">
            <StarIcon filled={favorite} />
          </button>
        </div>
        <TextField label="Website" value={url} onChange={setUrl} placeholder="https://example.com/login" type="url" error={fieldError('URL')} hint="Only https:// and http:// addresses are accepted." />
        <TextField label="Username or e-mail" value={username} onChange={setUsername} maxLength={512} error={fieldError('username')} />

        <div className="col-span-2">
          {changePassword ? (
            <>
              <PasswordField
                label="Password"
                value={password}
                onChange={setPassword}
                maxLength={4096}
                error={fieldError('password')}
                trailing={
                  <button type="button" className="icon-btn h-8 w-8" onClick={() => void generate()} aria-label="Generate a strong password" title="Generate">
                    <SparkIcon />
                  </button>
                }
              />
              <StrengthMeter password={password} context={[title, username]} />
            </>
          ) : (
            <div>
              <span className="label">Password</span>
              <div className="flex items-center gap-3">
                <span className="font-mono tracking-widest text-neutral-500">{loaded?.hasPassword ? '••••••••••••' : 'none'}</span>
                <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setChangePassword(true)}>
                  Change password
                </button>
                <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => void generate()}>
                  <SparkIcon className="h-3.5 w-3.5" /> Generate new
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="col-span-2">
          <span className="label">Two-factor authentication (TOTP)</span>
          {editing && loaded?.hasTotp && totpMode === 'keep' ? (
            <div className="flex items-center gap-3 text-sm text-neutral-300">
              Authenticator key saved{loaded.totp?.issuer ? ` (${loaded.totp.issuer})` : ''}.
              <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setTotpMode('set')}>
                Replace
              </button>
              <button type="button" className="btn-ghost px-2 py-1 text-xs text-red-300" onClick={() => setTotpMode('remove')}>
                Remove
              </button>
            </div>
          ) : totpMode === 'remove' ? (
            <div className="flex items-center gap-3 text-sm text-amber-300">
              The authenticator key will be removed when you save.
              <button type="button" className="btn-ghost px-2 py-1 text-xs" onClick={() => setTotpMode('keep')}>
                Undo
              </button>
            </div>
          ) : (
            <TextField label="" value={totp} onChange={setTotp} mono placeholder="Paste an otpauth:// link or the secret key (optional)" error={fieldError('authenticator key')} hint="Use the “can't scan the QR code?” text key from the website's 2FA setup." />
          )}
        </div>

        <div className="col-span-2">
          <label className="label" htmlFor="notes">
            Secure notes
          </label>
          {notesLoaded ? (
            <textarea id="notes" className="field min-h-24 resize-y" value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={10000} spellCheck={false} placeholder="Security questions, recovery codes… (encrypted)" />
          ) : (
            <button type="button" className="btn-secondary text-xs" onClick={() => void loadNotes()}>
              Show and edit notes
            </button>
          )}
        </div>
        <div className="col-span-2">
          <TextField label="Tags" value={tags} onChange={setTags} placeholder="work, finance" hint="Separate with commas." error={fieldError('tags')} />
        </div>
        {error && !error.field ? (
          <div className="col-span-2">
            <Banner kind="error">{error.message}</Banner>
          </div>
        ) : null}
      </form>
    </Modal>
  );
}
