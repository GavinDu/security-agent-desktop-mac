import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

test('production workspace starts bound to the exact managed legacy native host', () => {
  const app = readFileSync('src-tauri/src/app.rs', 'utf8');
  assert.equal((app.match(/NativeFileHost::new\(/g) ?? []).length, 1);
  assert.match(app, /let native_host = tauri::async_runtime::block_on/);
  assert.match(app, /WorkspaceWorker::start_legacy_bound\(\s*support,\s*MacKeychain,\s*&native_host,\s*&state,/);
  assert.match(app, /let host = native_host;\s*app.manage\(Arc::clone\(&host\)\)/);
  assert.doesNotMatch(app, /\.release_legacy_activation\(/);
});
