// Compiles the TypeScript once and assembles one loadable folder per browser:
//   dist/chrome   Chrome, Edge, Brave, Chromium  (Load unpacked)
//   dist/firefox  Firefox                        (about:debugging → Load Temporary Add-on)
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyManifest } from './verify-manifests.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const build = join(root, '.build');
const dist = join(root, 'dist');

for (const target of ['chrome', 'firefox']) verifyManifest(target);

rmSync(build, { recursive: true, force: true });
rmSync(dist, { recursive: true, force: true });
// Run TypeScript through node itself: node_modules/.bin/tsc is a shell script
// that execFileSync cannot start on Windows.
execFileSync(process.execPath, [join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(root, 'tsconfig.json')], { stdio: 'inherit' });

for (const target of ['chrome', 'firefox']) {
  const out = join(dist, target);
  mkdirSync(out, { recursive: true });
  cpSync(join(root, 'static', `manifest.${target}.json`), join(out, 'manifest.json'));
  for (const f of ['popup.html', 'popup.css', 'icons']) cpSync(join(root, 'static', f), join(out, f), { recursive: true });
  for (const f of ['shared.js', 'background.js', 'popup.js']) cpSync(join(build, f), join(out, f));
}
console.log('Extension built:');
console.log('  Chrome / Edge / Brave: load apps/extension/dist/chrome as an unpacked extension');
console.log('  Firefox: about:debugging → This Firefox → Load Temporary Add-on → apps/extension/dist/firefox/manifest.json');
