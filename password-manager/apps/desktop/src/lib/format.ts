export function formatDate(unixSecs: number): string {
  if (!unixSecs) return '—';
  return new Date(unixSecs * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function formatDateTime(unixSecs: number): string {
  if (!unixSecs) return '—';
  return new Date(unixSecs * 1000).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function relativeAge(unixSecs: number): string {
  const days = Math.floor((Date.now() / 1000 - unixSecs) / 86400);
  if (days < 1) return 'today';
  if (days < 2) return 'yesterday';
  if (days < 60) return `${days} days ago`;
  const months = Math.floor(days / 30);
  if (months < 24) return `${months} months ago`;
  return `${Math.floor(months / 12)} years ago`;
}

export function mmss(totalSecs: number): string {
  const m = Math.floor(totalSecs / 60);
  const s = totalSecs % 60;
  return `${m}:${s.toString().padStart(2, '0')}`;
}

export const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'] as const;

export function strengthLabel(score: number | null | undefined): string {
  if (score === null || score === undefined) return 'No password';
  return STRENGTH_LABELS[Math.max(0, Math.min(4, score))] ?? 'Unknown';
}

export function strengthColor(score: number | null | undefined): string {
  switch (score) {
    case 0:
      return 'bg-red-500';
    case 1:
      return 'bg-orange-500';
    case 2:
      return 'bg-amber-400';
    case 3:
      return 'bg-lime-400';
    case 4:
      return 'bg-emerald-400';
    default:
      return 'bg-neutral-700';
  }
}

export function strengthText(score: number | null | undefined): string {
  switch (score) {
    case 0:
    case 1:
      return 'text-red-400';
    case 2:
      return 'text-amber-300';
    case 3:
      return 'text-lime-300';
    case 4:
      return 'text-emerald-300';
    default:
      return 'text-neutral-500';
  }
}

export const LOCK_REASON_MESSAGES: Record<string, string> = {
  manual: 'Enter your master password to unlock.',
  idle: 'Locked automatically after a period of inactivity.',
  suspend: 'Locked because the computer went to sleep.',
  screen_locked: 'Locked because your screen was locked.',
  minimized: 'Locked because the window was minimized.',
  browser: 'Locked from the browser extension.',
  exit: 'Enter your master password to unlock.',
};

const EVENT_LABELS: Record<string, string> = {
  vault_created: 'Vault created',
  unlocked: 'Unlocked with master password',
  recovered_with_recovery_key: 'Unlocked with recovery key',
  failed_unlock_attempts: 'Failed unlock attempts',
  master_password_changed: 'Master password changed',
  recovery_key_regenerated: 'New recovery key issued',
  backup_exported: 'Encrypted backup exported',
  backup_imported: 'Backup imported',
  csv_imported: 'Browser CSV imported',
  settings_changed: 'Settings changed',
  extension_access_approved: 'Browser access approved',
  rollback_detected: 'Older vault file detected',
  secret_copied: 'Copied',
  secret_revealed: 'Revealed on screen',
  device_unlock_added: 'Biometric unlock set up',
  device_unlock_removed: 'Biometric unlock removed',
  unlocked_with_device: 'Unlocked with biometrics',
};

export function eventLabel(kind: string): string {
  return EVENT_LABELS[kind] ?? kind;
}

export function isWarningEvent(kind: string): boolean {
  return kind === 'failed_unlock_attempts' || kind === 'rollback_detected';
}
