import { build } from 'esbuild';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

// Fixture output is outside Tauri's production frontendDist (src-tauri/dist).
const out = 'src-tauri/target/native-approval-panel-fixture';
const html = await readFile('webview/index.html', 'utf8');
const sections = html.match(/<section class="panel" id="workspace-approvals">[\s\S]*?<\/section>/g);
if (sections?.length !== 1) throw Error('Expected one production workspace panel');
await mkdir(out, { recursive: true });
await writeFile(join(out, 'index.html'),
  '<!doctype html><meta charset="utf-8">' + sections[0] +
  '<script src="/approval-probe.js" defer></script>');
await build({
  entryPoints: ['scripts/fixtures/native-approval-panel.mjs'],
  bundle: true, target: 'es2022', format: 'iife', platform: 'browser',
  outfile: join(out, 'approval-probe.js'),
});
