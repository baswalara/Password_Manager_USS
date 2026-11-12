// Builds the native messaging host and places it where Tauri expects
// sidecar binaries (`binaries/<name>-<target-triple>`).
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, chmodSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const workspace = join(here, '..', '..', '..');
const triple = execFileSync('rustc', ['-vV'], { encoding: 'utf8' })
  .split('\n')
  .find((l) => l.startsWith('host:'))
  .slice(5)
  .trim();
execFileSync('cargo', ['build', '--release', '-p', 'aegis-native-host'], { cwd: workspace, stdio: 'inherit' });
const ext = process.platform === 'win32' ? '.exe' : '';
const outDir = join(here, '..', 'src-tauri', 'binaries');
mkdirSync(outDir, { recursive: true });
const dest = join(outDir, `aegis-native-host-${triple}${ext}`);
copyFileSync(join(process.env.CARGO_TARGET_DIR || join(workspace, 'target'), 'release', `aegis-native-host${ext}`), dest);
chmodSync(dest, 0o755);
console.log(`sidecar ready: ${dest}`);
