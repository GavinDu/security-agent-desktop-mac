import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const registry = readFileSync('src-tauri/src/tools/registry.rs', 'utf8');
const server = readFileSync('src-tauri/src/agent/server.rs', 'utf8');
const commands = readFileSync('src-tauri/src/tools/commands.rs', 'utf8');
const ui = readFileSync('webview/pages/app.ts', 'utf8');

test('one live approval policy controls shared Tauri and HTTP catalog visibility (#150)', () => {
  assert.match(registry, /pub fn list\(&self\) -> Vec<Value> \{/);
  assert.match(registry, /\.filter\(\|tool\| \{[\s\S]*?self\.gate\.policy\(name\) != Policy::Disable/);
  assert.match(commands, /pub async fn list_tools\([\s\S]*?native_tool_catalog\(&state\.registry\)/);
  const nativeCatalog = commands.slice(commands.indexOf('fn native_tool_catalog('), commands.indexOf('async fn invoke_native_tool('));
  assert.match(nativeCatalog, /registry\.list\(\)/);
  assert.match(nativeCatalog, /tools\.retain\(\|tool\|[\s\S]*?native_tool_allowed\(name\)/);
  assert.match(server, /async fn list_tools\([\s\S]*?state\.registry\.list\(\)/);
  assert.match(server, /tools\.retain\(\|tool\|/);
});

test('catalog is not treated as authorization; Disabled still gates invoke (#150)', () => {
  assert.match(registry, /fn disabled_tools_are_hidden_and_remain_denied_at_invocation\(\)/);
  assert.match(server, /fn shared_http_catalog_tracks_live_disabled_policy_without_restart\(\)/);
  const invoke = registry.slice(registry.indexOf('pub async fn invoke('), registry.indexOf('fn parse_object_arguments'));
  assert.match(invoke, /let epoch = self\.gate\.current_epoch\(\)\?;/);
  assert.match(invoke, /self\s*\.gate\s*\.require_policy_for_epoch\(\s*epoch,\s*"filesystem__read_file"/);
  assert.match(invoke, /self\s*\.gate\s*\.require_policy_for_epoch\(\s*epoch,\s*"bash__run"/);
  const shell = registry.slice(registry.indexOf('async fn dispatch_approved_shell('), registry.indexOf('pub async fn invoke('));
  assert.match(shell, /self\.gate\.try_owned_dispatch_for_epoch\(epoch\)\?/);
  assert.match(shell, /let approval = ApprovedShell \{\s*dispatch,\s*authority: ShellLaunchAuthority \{\s*gate: self\.gate\.clone\(\),\s*epoch,\s*admitted,/);
  assert.match(shell, /run_approved_shell\(command, directory, approval\)\.await\?/);
  const owner = registry.slice(registry.indexOf('async fn run_shell_worker'), registry.indexOf('async fn run_shell_owned('));
  assert.match(owner, /tokio::spawn\(async move \{[\s\S]*?let _dispatch = dispatch;[\s\S]*?let _permit = permit;[\s\S]*?execute\(cancel_rx\)\.await/);
  assert.match(registry, /fn canceled_shell_caller_retains_dispatch_until_cleanup_finishes\(\)/);
  assert.match(shell, /ensure_dispatch_policy\("bash__run", admitted\)\?/);
  assert.match(invoke, /\.dispatch_approved_shell\(epoch, admitted,/);
  assert.match(invoke, /\.read_approved_file\(\s*epoch,/);
  const worker = registry.slice(registry.indexOf('async fn read_approved_file('), registry.indexOf('pub async fn invoke('));
  assert.match(worker, /let dispatch = self\.gate\.try_owned_dispatch_for_epoch\(epoch\)\?;/);
  assert.match(worker, /spawn_blocking\(move \|\| \{[\s\S]*?let _dispatch = dispatch;/);
  assert.match(worker, /approval\.ensure_dispatch_policy\("filesystem__read_file", admitted\)\?/);
  assert.match(registry, /fn strengthened_builtin_policy_rejects_old_auto_admission\(\)/);
  assert.match(registry, /fn canceled_file_caller_retains_original_dispatch_until_worker_exit\(\)/);
  assert.doesNotMatch(invoke, /self\.gate\s*\.require\(/);
  assert.match(registry, /fn queued_epoch_rotation_denies_approved_builtin_dispatch\(\)/);
  assert.match(server, /request\.uri\(\)\.path\(\) != "\/health"/);
  assert.match(commands, /navigation::ensure_privileged_webview\(&window\)\?;/);
  assert.match(server, /ConnectInfo\(source\)/);
});

test('trusted desktop refreshes committed tool catalog, never publishes stale disabled policy (#150)', () => {
  const refresh = ui.slice(ui.indexOf('async function refresh()'), ui.indexOf('async function respond('));
  assert.match(refresh, /if \(epoch === policyEpoch && !policyWrites\.inFlight\) \{\s*el\('tools'\)\.textContent/);
  const save = ui.slice(ui.indexOf('async function saveBashPolicy()'), ui.indexOf("bashPolicy.addEventListener('change'"));
  assert.match(save, /let persisted = false;/);
  assert.match(save, /if \(!saved\) throw new Error\('Policy write in progress'\);/);
  assert.match(save, /el\('settingsNotice'\)\.textContent = 'Shell policy updated\.';\s*persisted = true;/);
  assert.match(save, /finally \{\s*policyEpoch \+= 1;\s*bashPolicy\.disabled = false;\s*workspacePanel\.invalidate\(\);\s*\}\s*(?:\/\/[^\n]*\n\s*)*if \(persisted\) await refresh\(\);/);
});
