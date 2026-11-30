import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';

test('native workspace panel fixture bundles actual component and exact production markup outside dist', async () => {
  const entry = await readFile('scripts/fixtures/native-approval-panel.mjs', 'utf8');
  const workflow = await readFile('.github/workflows/ci.yml', 'utf8');
  const build = await readFile('scripts/build-webview.mjs', 'utf8');
  const source = await readFile('webview/index.html', 'utf8');
  assert.match(entry, /mountWorkspaceApprovalPanel\(createWorkspaceApprovalReview\(\)\)/);
  assert.doesNotMatch(entry, /respond_workspace_approval|respond_approval/);
  assert.doesNotMatch(build, /native-approval-panel-fixture|approval-probe/);
  assert.match(workflow, /Verify bundled production workspace panel in actual WKWebView/);
  assert.match(workflow, /SECURITY_AGENT_FIXTURE_PANEL: '1'/);
  execFileSync(process.execPath, ['scripts/build-approval-panel-fixture.mjs']);
  const html = await readFile('src-tauri/target/native-approval-panel-fixture/index.html', 'utf8');
  const js = await readFile('src-tauri/target/native-approval-panel-fixture/approval-probe.js', 'utf8');
  assert.ok(html.includes(source.match(/<section class="panel" id="workspace-approvals">[\s\S]*?<\/section>/)[0]));
  assert.match(js, /prepare_workspace_approvals/);
  assert.match(js, /respond_workspace_approval/);
  assert.match(js, /security-agent-file:\/\/localhost\/approval/);
});
