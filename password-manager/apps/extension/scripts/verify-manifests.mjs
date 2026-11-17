// Fails the build if a manifest weakens the extension's security model or
// disagrees with the Rust side about which extension may start the native host.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const bridgeRs = readFileSync(join(root, '..', '..', 'crates', 'ipc', 'src', 'bridge.rs'), 'utf8');

function rustConst(name) {
  const m = bridgeRs.match(new RegExp(`pub const ${name}: &str = "([^"]+)"`));
  if (!m) throw new Error(`${name} not found in crates/ipc/src/bridge.rs`);
  return m[1];
}

const FORBIDDEN_KEYS = ['content_scripts', 'host_permissions', 'optional_host_permissions', 'externally_connectable', 'web_accessible_resources', 'devtools_page', 'options_page', 'side_panel'];

export function verifyManifest(target) {
  const manifest = JSON.parse(readFileSync(join(root, 'static', `manifest.${target}.json`), 'utf8'));
  const errors = [];
  const perms = [...(manifest.permissions ?? [])].sort().join(',');
  if (perms !== 'activeTab,nativeMessaging') errors.push(`permissions must be exactly activeTab + nativeMessaging (got "${perms}")`);
  for (const k of FORBIDDEN_KEYS) if (k in manifest) errors.push(`"${k}" would give web pages or other code a channel to the extension`);
  if (manifest.manifest_version !== 3) errors.push('manifest_version must be 3');
  const csp = manifest.content_security_policy?.extension_pages ?? '';
  if (!/script-src 'self'/.test(csp) || /unsafe-/.test(csp)) errors.push('extension_pages CSP must be script-src \'self\' without unsafe-*');

  if (target === 'chrome') {
    const der = Buffer.from(manifest.key ?? '', 'base64');
    const id = [...createHash('sha256').update(der).digest().subarray(0, 16)]
      .map((b) => String.fromCharCode(97 + (b >> 4)) + String.fromCharCode(97 + (b & 15)))
      .join('');
    if (id !== rustConst('EXTENSION_ID')) errors.push(`manifest key gives extension id ${id}, but bridge.rs pins ${rustConst('EXTENSION_ID')}`);
    if (!manifest.background?.service_worker) errors.push('chrome manifest needs background.service_worker');
  } else {
    const gecko = manifest.browser_specific_settings?.gecko?.id;
    if (gecko !== rustConst('FIREFOX_EXTENSION_ID')) errors.push(`gecko id "${gecko}" differs from FIREFOX_EXTENSION_ID in bridge.rs`);
    if (!manifest.background?.scripts?.length) errors.push('firefox manifest needs background.scripts');
    if ('key' in manifest) errors.push('firefox manifest must not contain "key"');
  }
  if (errors.length) throw new Error(`manifest.${target}.json:\n  - ${errors.join('\n  - ')}`);
  return manifest;
}
