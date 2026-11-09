// Mirrors of the Rust DTOs in crates/ipc/src/dto.rs (camelCase over IPC).

export type VaultState = 'no_vault' | 'locked' | 'unlocked' | 'damaged';

export type ErrorCode =
  | 'locked'
  | 'no_vault'
  | 'vault_exists'
  | 'wrong_password'
  | 'rate_limited'
  | 'tampered'
  | 'damaged'
  | 'unsupported'
  | 'invalid_input'
  | 'weak_password'
  | 'mismatch'
  | 'not_found'
  | 'busy'
  | 'io'
  | 'cancelled'
  | 'recovery_key_invalid'
  | 'limit_reached'
  | 'not_supported'
  | 'password_required'
  | 'internal';

export interface StrengthDto {
  score: number;
  crackTime: string;
  warning: string | null;
  suggestions: string[];
  guessesLog10: number;
  length: number;
}

export interface ErrorDto {
  code: ErrorCode;
  message: string;
  retryAfterMs?: number;
  field?: string;
  strength?: StrengthDto;
}

export interface DeviceSlotDto {
  id: string;
  kind: string;
  label: string;
  createdAt: number;
}

export interface DevicePinRequest {
  requestId: string;
  retry: boolean;
  attemptsLeft: number | null;
}

export interface DeviceUnlockInfo {
  slots: DeviceSlotDto[];
  passwordRequiredReason: string | null;
}

export interface AppStatus {
  state: VaultState;
  retryAfterMs: number;
  failedAttempts: number;
  counterResetDetected: boolean;
  hasPreviousVersion: boolean;
  biometric: { available: boolean; reason: string };
  bridgeSupported: boolean;
}

export interface UnlockResult {
  failedAttemptsSinceLastUnlock: number;
  rollbackDetected: boolean;
}

export interface RecoveryKeyDto {
  recoveryKey: string;
}

export interface CredentialSummary {
  id: string;
  title: string;
  username: string;
  url: string;
  host: string;
  tags: string[];
  favorite: boolean;
  hasTotp: boolean;
  hasPassword: boolean;
  strengthScore: number | null;
  reused: boolean;
  updatedAt: number;
}

export interface TotpInfo {
  issuer: string;
  account: string;
  digits: number;
  period: number;
  algorithm: string;
}

export interface CredentialDetail extends CredentialSummary {
  createdAt: number;
  passwordChangedAt: number;
  hasNotes: boolean;
  totp: TotpInfo | null;
  strength: StrengthDto | null;
  reusedWith: string[];
  passwordHistoryCount: number;
}

export type SecretField = 'username' | 'password' | 'totp' | 'notes';

export interface RevealedSecret {
  value: string;
  expiresInSecs?: number;
}

export interface CopyResult {
  clearsInSecs: number;
}

export interface CredentialInput {
  title: string;
  username: string;
  /** null = keep the current password (updates only) */
  password: string | null;
  url: string;
  /** null = keep the current notes (updates only) */
  notes: string | null;
  tags: string[];
  /** null = keep, '' = remove, otherwise otpauth:// URI or base32 key */
  totp: string | null;
  favorite: boolean;
}

export interface SettingsDto {
  autoLockSecs: number;
  clipboardClearSecs: number;
  lockOnMinimize: boolean;
  lockOnScreenLock: boolean;
  extensionBridgeEnabled: boolean;
}

// Generator policies keep the Rust field names (snake_case).
export interface PasswordPolicy {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoid_ambiguous: boolean;
}

export type Separator = 'hyphen' | 'space' | 'period' | 'underscore';

export interface PassphrasePolicy {
  words: number;
  separator: Separator;
  capitalize: boolean;
  include_number: boolean;
}

export interface GeneratedDto {
  value: string;
  entropyBits: number;
  strength: StrengthDto;
}

export interface ReportItem {
  id: string;
  title: string;
  username: string;
}

export interface SecurityReport {
  total: number;
  weak: ReportItem[];
  reusedGroups: ReportItem[][];
  old: ReportItem[];
  withoutTotp: number;
  emptyPasswords: ReportItem[];
  score: number;
}

export interface EventDto {
  at: number;
  kind: string;
  detail: string;
}

export interface ImportRowPreview {
  title: string;
  username: string;
  url: string;
  hasPassword: boolean;
  hasTotp: boolean;
  duplicate: boolean;
}

export interface ImportPreview {
  format: string;
  fileName: string;
  rows: ImportRowPreview[];
  skipped: string[];
  warnings: string[];
}

export interface ImportOutcome {
  added: number;
  skippedDuplicates: number;
}

export interface BridgeApprovalRequest {
  requestId: string;
  origin: string;
  action: string;
  credentialTitle: string | null;
}

export interface BridgeInfo {
  /** Weaknesses of this computer's setup that the app cannot fix itself. */
  environmentWarnings: string[];
  supported: boolean;
  running: boolean;
  extensionId: string;
  hostName: string;
  hostInstalled: boolean;
  processHardened: boolean;
  keysMemoryLocked: boolean;
}

export type LockReason = 'manual' | 'idle' | 'suspend' | 'screen_locked' | 'minimized' | 'browser' | 'exit';
