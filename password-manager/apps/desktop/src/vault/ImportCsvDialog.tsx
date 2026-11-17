import { useState } from 'react';

import { UploadIcon } from '../components/icons';
import { Banner, ConfirmDialog, Modal, Spinner, useToast } from '../components/ui';
import { api, errorMessage } from '../lib/api';
import type { ImportOutcome, ImportPreview } from '../lib/types';

/**
 * Three steps: warn about plaintext exports → preview (no passwords shown) →
 * import, then offer to delete the plaintext CSV.
 */
export function ImportCsvDialog({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [outcome, setOutcome] = useState<ImportOutcome | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleted, setDeleted] = useState(false);

  async function choose() {
    setBusy(true);
    setError(null);
    try {
      const p = await api.selectCsvFile();
      if (p) setPreview(p);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  async function commit() {
    setBusy(true);
    setError(null);
    try {
      setOutcome(await api.importCsvCommit());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  function close() {
    if (preview && !outcome) void api.importCsvCancel();
    onClose();
  }

  async function deleteCsv() {
    setConfirmDelete(false);
    try {
      await api.deleteImportedCsv();
      setDeleted(true);
      toast('The CSV file was deleted', 'success');
    } catch (e) {
      setError(errorMessage(e));
    }
  }

  const newRows = preview ? preview.rows.filter((r) => !r.duplicate).length : 0;

  return (
    <Modal
      title="Import from your browser"
      onClose={close}
      wide
      dismissable={!busy}
      footer={
        outcome ? (
          <button type="button" className="btn-primary" onClick={onClose}>
            Done
          </button>
        ) : preview ? (
          <>
            <button type="button" className="btn-secondary" onClick={close} disabled={busy}>
              Cancel
            </button>
            <button type="button" className="btn-primary" onClick={() => void commit()} disabled={busy || newRows === 0}>
              {busy ? <Spinner /> : null} Import {newRows} login{newRows === 1 ? '' : 's'}
            </button>
          </>
        ) : (
          <button type="button" className="btn-secondary" onClick={close}>
            Cancel
          </button>
        )
      }
    >
      {outcome ? (
        <div className="space-y-4">
          <Banner kind="success" title="Import complete">
            Added {outcome.added} login{outcome.added === 1 ? '' : 's'}
            {outcome.skippedDuplicates ? `; skipped ${outcome.skippedDuplicates} that were already in your vault` : ''}. Imported logins are tagged “imported”.
          </Banner>
          {!deleted ? (
            <Banner kind="warning" title="Delete the CSV file now">
              The exported file contains all your passwords in plain text. Anyone or any program that reads it can see them.
              <div className="mt-3">
                <button type="button" className="btn-danger px-3 py-1.5 text-xs" onClick={() => setConfirmDelete(true)}>
                  Delete {preview?.fileName}
                </button>
              </div>
            </Banner>
          ) : null}
        </div>
      ) : !preview ? (
        <div className="space-y-4">
          <Banner kind="warning" title="Browser exports are not encrypted">
            A CSV export contains every password in plain text. Export it, import it here straight away, and delete it afterwards – Aegis Vault can delete it for you.
          </Banner>
          <ol className="list-inside list-decimal space-y-1 text-sm text-neutral-300">
            <li>Chrome / Brave / Edge: Settings → Passwords → Export passwords.</li>
            <li>Firefox: about:logins → ⋯ → Export logins.</li>
            <li>Bitwarden: Tools → Export vault → .csv.</li>
          </ol>
          <button type="button" className="btn-primary w-full" onClick={() => void choose()} disabled={busy}>
            {busy ? <Spinner /> : <UploadIcon />} Choose CSV file
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          <p className="text-sm text-neutral-300">
            <strong className="text-white">{preview.fileName}</strong> · detected format: {preview.format}. Passwords are not shown in this preview.
          </p>
          {preview.warnings.length ? (
            <Banner kind="warning" title={`${preview.warnings.length} warning${preview.warnings.length === 1 ? '' : 's'}`}>
              <ul className="list-inside list-disc">
                {preview.warnings.slice(0, 6).map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
            </Banner>
          ) : null}
          {preview.skipped.length ? (
            <details className="text-xs text-neutral-400">
              <summary className="cursor-pointer">{preview.skipped.length} row(s) will be skipped</summary>
              <ul className="mt-2 list-inside list-disc">
                {preview.skipped.slice(0, 20).map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ul>
            </details>
          ) : null}
          <div className="max-h-72 overflow-y-auto rounded-lg border border-neutral-800">
            <table className="w-full text-left text-sm">
              <thead className="sticky top-0 bg-neutral-900 text-xs uppercase text-neutral-500">
                <tr>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Username</th>
                  <th className="px-3 py-2">Website</th>
                  <th className="px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-800">
                {preview.rows.map((r, i) => (
                  <tr key={`${r.title}-${r.username}-${i}`} className={r.duplicate ? 'opacity-50' : ''}>
                    <td className="max-w-[10rem] truncate px-3 py-1.5">{r.title}</td>
                    <td className="max-w-[10rem] truncate px-3 py-1.5 text-neutral-400">{r.username}</td>
                    <td className="max-w-[12rem] truncate px-3 py-1.5 text-neutral-400">{r.url}</td>
                    <td className="px-3 py-1.5 text-xs">{r.duplicate ? 'already saved' : r.hasPassword ? 'new' : 'new (no password)'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {error ? (
        <div className="mt-4">
          <Banner kind="error">{error}</Banner>
        </div>
      ) : null}
      {confirmDelete ? (
        <ConfirmDialog
          title="Delete the CSV file?"
          message="The file will be overwritten and deleted. On SSDs a copy may survive in free space; empty your trash and avoid keeping exports in cloud-synced folders."
          confirmLabel="Delete file"
          danger
          onCancel={() => setConfirmDelete(false)}
          onConfirm={() => void deleteCsv()}
        />
      ) : null}
    </Modal>
  );
}
