// Tauri isolation application (runs in a separate, sandboxed iframe).
//
// Every IPC message from the main UI passes through this hook before Tauri
// encrypts it (AES-GCM, key created at runtime) and hands it to the Rust core,
// which only accepts messages encrypted by this context. Checks:
//   * the command must be one of Aegis Vault's allow-listed commands (the same
//     list as src-tauri/build.rs – checked by scripts/security-check.sh);
//   * the arguments must be a plain object below a size cap, with exactly the
//     argument names that command takes (ARG_SHAPES) and the expected types.
// Rejected calls are rewritten to a command the core's ACL does not know, so
// the caller receives an error instead of hanging.
//
// Honest scope (BUG-037): a compromised script in the main UI can still call
// every allow-listed command with well-formed arguments – exactly what the
// legitimate UI can do. This hook only removes malformed or unexpected calls;
// every security decision is made, and every argument validated, in Rust.
'use strict';

const COMMANDS = [
  'app_status',
  'create_vault',
  'unlock',
  'recover',
  'lock_vault',
  'touch',
  'list_credentials',
  'get_credential',
  'reveal_secret',
  'copy_secret',
  'copy_generated',
  'add_credential',
  'update_credential',
  'delete_credential',
  'get_settings',
  'update_settings',
  'security_report',
  'security_events',
  'generate_password',
  'generate_passphrase',
  'check_strength',
  'change_master_password',
  'regenerate_recovery_key',
  'copy_recovery_key',
  'acknowledge_recovery_key',
  'export_backup',
  'select_backup_file',
  'restore_backup',
  'merge_backup',
  'select_csv_file',
  'import_csv_commit',
  'import_csv_cancel',
  'delete_imported_csv',
  'restore_previous_version',
  'start_over_damaged',
  'open_credential_url',
  'pending_bridge_requests',
  'respond_bridge_request',
  'bridge_info',
  'device_unlock_info',
  'add_device_unlock',
  'remove_device_unlock',
  'unlock_with_device',
  'respond_device_pin',
];
const PLUGIN_COMMANDS = ['plugin:event|listen', 'plugin:event|unlisten'];
const ALLOWED = new Set([...COMMANDS, ...PLUGIN_COMMANDS]);
const MAX_ARGS_BYTES = 256 * 1024;
const REJECTED = 'aegis_isolation_rejected';

// Argument names and types per command ('s' string, 'b' boolean, 'o' object,
// 'a' array, 's?' string or null). Commands not listed take no arguments.
const ARG_SHAPES = {
  create_vault: { password: 's', confirm: 's' },
  unlock: { password: 's' },
  recover: { recoveryKey: 's', newPassword: 's', confirm: 's' },
  get_credential: { id: 's' },
  reveal_secret: { id: 's', field: 's' },
  copy_secret: { id: 's', field: 's' },
  copy_generated: { value: 's' },
  add_credential: { input: 'o' },
  update_credential: { id: 's', input: 'o' },
  delete_credential: { id: 's' },
  update_settings: { settings: 'o', currentPassword: 's?' },
  generate_password: { policy: 'o' },
  generate_passphrase: { policy: 'o' },
  check_strength: { password: 's', context: 'a' },
  change_master_password: { current: 's', newPassword: 's', confirm: 's' },
  regenerate_recovery_key: { current: 's' },
  restore_backup: { password: 's' },
  merge_backup: { password: 's' },
  open_credential_url: { id: 's' },
  respond_bridge_request: { requestId: 's', allow: 'b' },
  add_device_unlock: { label: 's', currentPassword: 's' },
  remove_device_unlock: { id: 's', currentPassword: 's' },
  unlock_with_device: { id: 's' },
  respond_device_pin: { requestId: 's', pin: 's?' },
};

function typeOk(value, type) {
  switch (type) {
    case 's':
      return typeof value === 'string';
    case 's?':
      return value === null || value === undefined || typeof value === 'string';
    case 'b':
      return typeof value === 'boolean';
    case 'a':
      return Array.isArray(value);
    case 'o':
      return value !== null && typeof value === 'object' && !Array.isArray(value);
    default:
      return false;
  }
}

function argsAcceptable(cmd, args) {
  if (args === undefined || args === null) args = {};
  if (typeof args !== 'object' || Array.isArray(args)) return false;
  let size;
  try {
    size = JSON.stringify(args).length;
  } catch {
    return false;
  }
  if (size > MAX_ARGS_BYTES) return false;
  // The event plugin's own arguments are validated by Tauri.
  if (PLUGIN_COMMANDS.includes(cmd)) return true;
  const shape = ARG_SHAPES[cmd] || {};
  for (const key of Object.keys(args)) {
    if (!Object.prototype.hasOwnProperty.call(shape, key)) return false;
  }
  for (const [key, type] of Object.entries(shape)) {
    if (!typeOk(args[key], type)) return false;
  }
  return true;
}

window.__TAURI_ISOLATION_HOOK__ = (message) => {
  const ok =
    message && typeof message.cmd === 'string' && ALLOWED.has(message.cmd) && argsAcceptable(message.cmd, message.payload);
  if (ok) return message;
  return { ...message, cmd: REJECTED, payload: {} };
};
