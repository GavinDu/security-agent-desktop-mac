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
  plugins: [{
    name: 'fixture-only-native-ack-delay',
    setup(builder) {
      // Only the production adapter's import is intercepted. Real IPC still
      // executes and the Rust fixture independently verifies its waiter.
      builder.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, args => {
        if (args.importer.endsWith('/webview/bridges/workspace-approval.ts'))
          return { path: 'real-ipc-delayed-ack', namespace: 'fixture-ack' };
      });
      builder.onLoad({ filter: /.*/, namespace: 'fixture-ack' }, () => ({
        loader: 'js', resolveDir: process.cwd(),
        contents: `
          import { invoke as nativeInvoke } from '@tauri-apps/api/core';
          let decisions = 0;
          export async function invoke(command, args) {
            const result = await nativeInvoke(command, args);
            if (command === 'respond_workspace_approval' && ++decisions === 2) {
              if (result !== true) throw Error('fixture native acknowledgement');
              await new Promise(resolve => setTimeout(resolve, 3400));
            }
            return result;
          }
        `,
      }));
    },
  }],
});
