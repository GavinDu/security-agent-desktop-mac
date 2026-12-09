import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('trusted process Exit, not WebView CloseRequested, cancels pending Ask (#208)', async () => {
  const app = await readFile('src-tauri/src/app.rs', 'utf8');
  assert.match(app, /matches!\(&event, tauri::RunEvent::Exit\)/);
  assert.match(app, /app\.try_state::<Arc<AgentState>>\(\)/);
  assert.match(app, /state\.begin_shutdown\(\)/);
  const state = await readFile('src-tauri/src/agent/mod.rs', 'utf8');
  const terminal = state.slice(state.indexOf('fn begin_shutdown('), state.indexOf('fn ensure_running('));
  assert.match(terminal, /self\.registry\.begin_shutdown\(\)/);
  assert.match(terminal, /self\.gate\.cancel_pending_for_shutdown\(\)/);
  assert.match(app, /WindowEvent::CloseRequested \{ api, \.\. \}/);
  assert.match(app, /api\.prevent_close\(\)/);
  assert.match(app, /window\.hide\(\)/);
  const invokes = app.slice(app.indexOf('.invoke_handler('), app.indexOf('.on_window_event('));
  assert.doesNotMatch(invokes, /begin_shutdown|cancel_pending_for_shutdown/);
  const server = await readFile('src-tauri/src/agent/server.rs', 'utf8');
  const routes = server.slice(server.indexOf('pub fn router('), server.indexOf('pub async fn serve('));
  assert.doesNotMatch(routes, /shutdown|cancel_pending/);
});

test('shutdown and late approval cannot resurrect an old UUID (#208)', async () => {
  const src = await readFile('src-tauri/src/tools/approvals.rs', 'utf8');
  assert.match(src, /shutting_down: AtomicBool/);
  assert.match(src, /fn cancel_pending_for_shutdown\(&self\) -> Result<usize, String>/);
  assert.match(src, /self\.shutting_down\.store\(true, Ordering::SeqCst\)/);
  const close = src.slice(src.indexOf('fn cancel_pending_for_shutdown('), src.indexOf('pub async fn resolve('));
  assert.match(close, /std::mem::take\(&mut pending\.entries\)/);
  assert.match(close, /drop\(senders\)/);
  assert.doesNotMatch(close, /send\(true\)/);
  const resolve = src.slice(src.indexOf('pub async fn resolve('), src.indexOf('#[cfg(test)]\nmod tests'));
  assert.match(resolve, /if self\.shutting_down\.load\(Ordering::SeqCst\)/);
  assert.match(resolve, /return false/);
  assert.match(resolve, /pending\.entries\.remove\(&id\)/);
  const require = src.slice(src.indexOf('pub async fn require('), src.indexOf('fn cancel_pending_for_shutdown('));
  assert.match(require, /Approval system shutting down/);
  assert.match(require, /pending\.entries\.insert\(\s*id,\s*PendingApproval\s*\{[\s\S]*?sender,/);
  assert.match(src, /fn trusted_exit_cancels_thirty_two_pending_asks_and_rejects_late_replies/);
  assert.match(src, /fn poisoned_pending_shutdown_fails_closed_without_recovery_to_approve/);
  assert.match(src, /MAX_PENDING_APPROVALS/);
});


test('dormant workspace worker belongs only to trusted native lifecycle (#322)', async () => {
  const app = await readFile('src-tauri/src/app.rs', 'utf8');
  const invokes = app.slice(app.indexOf('.invoke_handler('), app.indexOf('.on_window_event('));
  // Only exact preview-ticket and decision commands; no activation, direct
  // preview or execution command may be registered.
  assert.match(invokes, /tools::commands::prepare_workspace_approvals,/);
  assert.match(invokes, /tools::commands::respond_workspace_approval,/);
  assert.match(invokes, /tools::commands::prepare_workspace_catalog,/);
  assert.doesNotMatch(invokes
    .replace('tools::commands::prepare_workspace_approvals,', '')
    .replace('tools::commands::respond_workspace_approval,', '')
    .replace('tools::commands::prepare_workspace_catalog,', ''), /workspace|enroll|activate/i);
  const commands = await readFile('src-tauri/src/tools/commands.rs', 'utf8');
  const prepare = commands.slice(commands.indexOf('pub fn prepare_workspace_approvals('), commands.indexOf('// Never return file bytes'));
  assert.match(prepare, /Result<String, String>/);
  assert.match(prepare, /navigation::ensure_privileged_webview\(&window\)\?/);
  assert.doesNotMatch(prepare, /AgentState|state\.ensure_running\(\)/);
  assert.match(prepare, /native_approval::resolve\(&window, token, id, allow\)/);
  assert.match(prepare, /native_approval::prepare\(&window\)/);
  const native = await readFile('src-tauri/src/tools/native_approval.rs', 'utf8');
  assert.match(native, /ticket\.lease\.publish\(/);
  assert.match(native, /current\.remaining\.remove\(&id\)/);
  assert.match(native, /current\.lease\.resolve\(id, allow\)/);
  assert.match(commands, /native_approval::resolve\(&window, token, id, allow\)/);
  const productionNative = native.split('#[cfg(test)]')[0];
  assert.equal((productionNative.match(/document\.with_workspace_document\(/g) ?? []).length, 3);
  const host = await readFile('src-tauri/src/tools/native_host.rs', 'utf8');
  assert.match(host, /matches!\(\*phase, Phase::Active \| Phase::WorkspaceOnly\)/);
  assert.match(host, /self\.session\.close\(\)\?;[\s\S]*?\*phase = Phase::WorkspaceOnly/);
  assert.doesNotMatch(native.split('#[cfg(test)]')[0], /\.activate\(|\.enroll\(|\.run\(|state\.gate/);
  const setup = app.slice(app.indexOf('.setup('), app.indexOf('.build(tauri::generate_context'));
  assert.ok(setup.indexOf('app.manage(instance)') < setup.indexOf('WorkspaceWorker::start_legacy_bound('));
  assert.ok(setup.indexOf('AgentState::new_with_local_model(') < setup.indexOf('WorkspaceWorker::start_legacy_bound('));
  assert.ok(setup.indexOf('let native_host =') < setup.indexOf('WorkspaceWorker::start_legacy_bound('));
  assert.doesNotMatch(setup, /\.release_legacy_activation\(/);
  assert.match(setup, /app\.manage\(WorkspaceHost::new\(worker\)\)/);
  assert.doesNotMatch(setup, /worker\.(enroll|activate)\(/);
  const events = app.slice(app.indexOf('.on_window_event('), app.indexOf('.setup('));
  const destroyed = events.indexOf('if is_trusted_main_destroyed');
  assert.ok(destroyed >= 0);
  assert.doesNotMatch(events.slice(0, destroyed), /stop_workspace/);
  assert.match(events.slice(destroyed), /stop_workspace\(window\.app_handle\(\)\)/);
  const exit = app.slice(app.indexOf('if matches!(&event, tauri::RunEvent::Exit)'));
  assert.match(exit, /stop_workspace\(app\)/);
});

test('native workspace producer emits only a document-fenced unit hint (#423)', async () => {
  const app = await readFile('src-tauri/src/app.rs', 'utf8');
  const producer = app.slice(app.indexOf('async fn forward_workspace_approval_wakeups('), app.indexOf('pub fn run()'));
  assert.match(producer, /app\.emit_to\("main", "security-agent:\/\/workspace-approval", \(\)\)/);
  assert.equal((producer.match(/\.emit_to\(/g) ?? []).length, 1);
  assert.match(producer, /subscription\.publish_native_wakeup\(&document, emit\)/);
  assert.match(producer, /subscription\.wait_hint\(\)\.await/);
  assert.match(producer, /Ok\(false\) => continue/);
  assert.match(producer, /while !document\.workspace_document_closed\(\)/);
  assert.doesNotMatch(producer, /next_snapshot|\.preview|\.requests|\.activate\(/);
  assert.equal((app.match(/spawn\(forward_workspace_approval_wakeups\(/g) ?? []).length, 1);
  const worker = await readFile('src-tauri/src/settings/workspace_worker.rs', 'utf8');
  assert.match(worker, /document\.with_workspace_document\(\|\| self\.lease\.publish_wakeup\(publish\)\)/);
});
