import { LockIcon, ShieldIcon, UploadIcon } from '../components/icons';
import { AuthLayout } from './AuthLayout';

export function Welcome({ onCreate, onRestore }: { onCreate: () => void; onRestore: () => void }) {
  return (
    <AuthLayout title="Welcome to Aegis Vault" subtitle="A password manager that keeps everything on this computer, encrypted.">
      <ul className="space-y-4 text-sm text-neutral-300">
        <li className="flex gap-3">
          <ShieldIcon className="mt-0.5 h-5 w-5 shrink-0 text-accent-400" />
          <span>
            Your logins are encrypted with <strong className="text-white">Argon2id + XChaCha20-Poly1305</strong> in a single file. Nothing is sent to any server.
          </span>
        </li>
        <li className="flex gap-3">
          <LockIcon className="mt-0.5 h-5 w-5 shrink-0 text-accent-400" />
          <span>Only your master password (or your one-time recovery key) can open the vault. We never store it.</span>
        </li>
      </ul>
      <div className="mt-7 flex flex-col gap-3">
        <button type="button" className="btn-primary py-3" onClick={onCreate} autoFocus>
          Create a new vault
        </button>
        <button type="button" className="btn-secondary" onClick={onRestore}>
          <UploadIcon /> Restore from an encrypted backup
        </button>
      </div>
    </AuthLayout>
  );
}
