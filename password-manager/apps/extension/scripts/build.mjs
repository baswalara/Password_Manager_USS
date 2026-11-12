// Compiles the popup with tsc and copies the static files into dist/.
import { execFileSync } from 'node:child_process';
import { cpSync, rmSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'dist');
rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });
execFileSync(process.execPath, [join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(root, 'tsconfig.json')], { stdio: 'inherit' });
for (const f of ['manifest.json', 'popup.html', 'popup.css', 'icons']) {
  cpSync(join(root, 'static', f), join(dist, f), { recursive: true });
}
console.log('Extension built: load apps/extension/dist as an unpacked extension.');
