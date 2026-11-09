// Tauri isolation application (runs in a separate, sandboxed iframe).
//
// Every IPC message from the main UI passes through this hook before Tauri
// encrypts it (AES-GCM, key created at runtime) and hands it to the Rust core,
// which only accepts messages encrypted by this context. A compromised script
// in the main UI (e.g. a malicious npm dependency) therefore cannot reach the
// core without passing these checks:
//   * the command must be one of Aegis Vault's allow-listed commands (the same
//     list as src-tauri/build.rs – checked by scripts/security-check.sh);
//   * the arguments must be a plain object below a size cap.
// Rejected calls are rewritten to a command the core's ACL does not know, so
// the caller receives an error instead of hanging. The Rust core still
// validates every argument itself – this is defence in depth.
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

function argsAcceptable(args) {
  if (args === undefined || args === null) return true;
  if (typeof args !== 'object' || Array.isArray(args)) return false;
  let size;
  try {
    size = JSON.stringify(args).length;
  } catch {
    return false;
  }
  return size <= MAX_ARGS_BYTES;
}

window.__TAURI_ISOLATION_HOOK__ = (message) => {
  const ok = message && typeof message.cmd === 'string' && ALLOWED.has(message.cmd) && argsAcceptable(message.payload);
  if (ok) return message;
  return { ...message, cmd: REJECTED, payload: {} };
};
