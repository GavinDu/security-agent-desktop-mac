import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('post-approval policy and grant changes deny stale shell/file dispatch (#121)', async () => {
  const source = await readFile('src-tauri/src/tools/registry.rs', 'utf8');
  assert.match(source, /fn reauthorize_after_approval\(&self, tool: &str, approved: &Path\)/);
  assert.match(source, /self\.gate\.policy\(tool\) == Policy::Disable/);
  assert.match(source, /let current = self\s*\.allowed_path_for_tool\(approved\.to_path_buf\(\), tool == "bash__run"\)\s*\.await\?/);
  assert.match(source, /if current != approved/);
  assert.match(source, /self\.reauthorize_after_approval\("filesystem__read_file", &path\)\s*\.await\?/);
  assert.match(source, /self\.reauthorize_after_approval\("bash__run", &directory\)\s*\.await\?/);
  assert.match(source, /async fn revoked_root_after_approval_request_cannot_launch_bash/);
  assert.match(source, /async fn disabling_file_tool_during_approval_denies_stale_approval/);
  assert.match(source, /async fn replacing_approved_file_name_during_approval_is_denied/);
  const invoke = source.slice(source.indexOf('pub async fn invoke('), source.indexOf('fn parse_object_arguments'));
  const file = invoke.slice(invoke.indexOf('"filesystem__read_file" => {'), invoke.indexOf('"bash__run" => {'));
  const shell = invoke.slice(invoke.indexOf('"bash__run" => {'));
  assert.match(file, /let admitted = self\s*\.gate\s*\.require_policy_for_epoch\(\s*epoch,\s*"filesystem__read_file"[\s\S]*?\.await\?;[\s\S]*?self\.reauthorize_after_approval\("filesystem__read_file", &path\)\s*\.await\?;[\s\S]*?\.read_approved_file\(\s*epoch,\s*admitted,/);
  assert.match(shell, /let admitted = self\s*\.gate\s*\.require_policy_for_epoch\(\s*epoch,\s*"bash__run"[\s\S]*?\.await\?;[\s\S]*?self\.reauthorize_after_approval\("bash__run", &directory\)\s*\.await\?;[\s\S]*?\.dispatch_approved_shell\(epoch, admitted,/);
  const fileWorker = source.slice(source.indexOf('async fn read_approved_file('), source.indexOf('async fn dispatch_approved_shell('));
  assert.match(fileWorker, /ensure_dispatch_policy\("filesystem__read_file", admitted\)\?;[\s\S]*?tokio::task::spawn_blocking\(move \|\| \{[\s\S]*?approval\.ensure_dispatch_policy\("filesystem__read_file", admitted\)\?;[\s\S]*?Self::scoped_read_with_lease/);
  const shellWorker = source.slice(source.indexOf('async fn dispatch_approved_shell('), source.indexOf('pub async fn invoke('));
  assert.match(shellWorker, /ensure_dispatch_policy\("bash__run", admitted\)\?;[\s\S]*?run_approved_shell\(command, directory/);
  assert.match(source, /Command::new\("\/bin\/sh"\)/);
});
