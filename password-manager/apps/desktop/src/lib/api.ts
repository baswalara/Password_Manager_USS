// Typed wrapper around the Tauri IPC commands. The UI holds no keys and makes
// no security decisions: every call below is validated and enforced by the
// Rust core. File paths never appear here – the core opens file dialogs.

import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';

import type {
  AppStatus,
  BridgeApprovalRequest,
  BridgeInfo,
  CopyResult,
  CredentialDetail,
  CredentialInput,
  CredentialSummary,
  DevicePinRequest,
  DeviceSlotDto,
  DeviceUnlockInfo,
  ErrorCode,
  ErrorDto,
  EventDto,
  GeneratedDto,
  ImportOutcome,
  ImportPreview,
  LockReason,
  PassphrasePolicy,
  PasswordPolicy,
  RecoveryKeyDto,
  RevealedSecret,
  SecretField,
  SecurityReport,
  SettingsDto,
  StrengthDto,
  UnlockResult,
} from './types';

export class ApiError extends Error {
  readonly dto: ErrorDto;

  constructor(dto: ErrorDto) {
    super(dto.message);
    this.dto = dto;
  }

  get code(): ErrorCode {
    return this.dto.code;
  }
}

function toErrorDto(e: unknown): ErrorDto {
  if (e && typeof e === 'object' && 'code' in e && 'message' in e) {
    return e as ErrorDto;
  }
  return { code: 'internal', message: 'Something went wrong. Your vault has not been changed.' };
}

const lockListeners = new Set<() => void>();

/** Registers a callback fired whenever the core reports that the vault is locked. */
export function onLockedError(cb: () => void): () => void {
  lockListeners.add(cb);
  return () => lockListeners.delete(cb);
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    const dto = toErrorDto(e);
    if (dto.code === 'locked') {
      lockListeners.forEach((cb) => cb());
    }
    throw new ApiError(dto);
  }
}

export const api = {
  status: () => call<AppStatus>('app_status'),
  createVault: (password: string, confirm: string) => call<RecoveryKeyDto>('create_vault', { password, confirm }),
  unlock: (password: string) => call<UnlockResult>('unlock', { password }),
  recover: (recoveryKey: string, newPassword: string, confirm: string) =>
    call<RecoveryKeyDto>('recover', { recoveryKey, newPassword, confirm }),
  lock: () => call<null>('lock_vault'),
  touch: () => call<null>('touch'),
  restorePreviousVersion: () => call<null>('restore_previous_version'),
  startOverDamaged: () => call<null>('start_over_damaged'),

  list: () => call<CredentialSummary[]>('list_credentials'),
  get: (id: string) => call<CredentialDetail>('get_credential', { id }),
  reveal: (id: string, field: Exclude<SecretField, 'username'>) => call<RevealedSecret>('reveal_secret', { id, field }),
  copy: (id: string, field: Exclude<SecretField, 'notes'>) => call<CopyResult>('copy_secret', { id, field }),
  copyGenerated: (value: string) => call<CopyResult>('copy_generated', { value }),
  add: (input: CredentialInput) => call<string>('add_credential', { input }),
  update: (id: string, input: CredentialInput) => call<null>('update_credential', { id, input }),
  remove: (id: string) => call<null>('delete_credential', { id }),
  openUrl: (id: string) => call<null>('open_credential_url', { id }),

  getSettings: () => call<SettingsDto>('get_settings'),
  /** Changes that weaken protection need `currentPassword` (the core answers `password_required`). */
  updateSettings: (settings: SettingsDto, currentPassword: string | null = null) =>
    call<SettingsDto>('update_settings', { settings, currentPassword }),
  securityReport: () => call<SecurityReport>('security_report'),
  securityEvents: () => call<EventDto[]>('security_events'),
  generatePassword: (policy: PasswordPolicy) => call<GeneratedDto>('generate_password', { policy }),
  generatePassphrase: (policy: PassphrasePolicy) => call<GeneratedDto>('generate_passphrase', { policy }),
  checkStrength: (password: string, context: string[] = []) => call<StrengthDto>('check_strength', { password, context }),

  changeMasterPassword: (current: string, newPassword: string, confirm: string) =>
    call<RecoveryKeyDto>('change_master_password', { current, newPassword, confirm }),
  regenerateRecoveryKey: (current: string) => call<RecoveryKeyDto>('regenerate_recovery_key', { current }),
  copyRecoveryKey: () => call<CopyResult>('copy_recovery_key'),
  acknowledgeRecoveryKey: () => call<null>('acknowledge_recovery_key'),

  exportBackup: () => call<boolean>('export_backup'),
  selectBackupFile: () => call<string | null>('select_backup_file'),
  restoreBackup: (password: string) => call<UnlockResult>('restore_backup', { password }),
  mergeBackup: (password: string) => call<ImportOutcome>('merge_backup', { password }),
  selectCsvFile: () => call<ImportPreview | null>('select_csv_file'),
  importCsvCommit: () => call<ImportOutcome>('import_csv_commit'),
  importCsvCancel: () => call<null>('import_csv_cancel'),
  deleteImportedCsv: () => call<null>('delete_imported_csv'),

  bridgeInfo: () => call<BridgeInfo>('bridge_info'),
  deviceUnlockInfo: () => call<DeviceUnlockInfo>('device_unlock_info'),
  addDeviceUnlock: (label: string, currentPassword: string) =>
    call<DeviceSlotDto>('add_device_unlock', { label, currentPassword }),
  removeDeviceUnlock: (id: string, currentPassword: string) => call<null>('remove_device_unlock', { id, currentPassword }),
  unlockWithDevice: (id: string) => call<UnlockResult>('unlock_with_device', { id }),
  respondDevicePin: (requestId: string, pin: string | null) => call<boolean>('respond_device_pin', { requestId, pin }),
  pendingBridgeRequests: () => call<BridgeApprovalRequest[]>('pending_bridge_requests'),
  respondBridgeRequest: (requestId: string, allow: boolean) =>
    call<null>('respond_bridge_request', { requestId, allow }),
};

export const events = {
  onVaultLocked: (cb: (reason: LockReason) => void): Promise<UnlistenFn> =>
    listen<{ reason: LockReason }>('vault-locked', (e) => cb(e.payload.reason)),
  onClipboardCleared: (cb: () => void): Promise<UnlistenFn> => listen('clipboard-cleared', () => cb()),
  onBridgeRequest: (cb: (r: BridgeApprovalRequest) => void): Promise<UnlistenFn> =>
    listen<BridgeApprovalRequest>('bridge-request', (e) => cb(e.payload)),
  onBridgeRequestClosed: (cb: (id: string) => void): Promise<UnlistenFn> =>
    listen<string>('bridge-request-closed', (e) => cb(e.payload)),
  onDevicePinRequest: (cb: (r: DevicePinRequest) => void): Promise<UnlistenFn> =>
    listen<DevicePinRequest>('device-pin-request', (e) => cb(e.payload)),
};

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  return 'Something went wrong. Your vault has not been changed.';
}
