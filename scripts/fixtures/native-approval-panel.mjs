// Test-only entry: uses actual production panel and adapter, not a mock gate.
import { invoke } from '@tauri-apps/api/core';
import { mountWorkspaceApprovalPanel } from '../../webview/pages/workspace-approval-panel';
import { createWorkspaceApprovalReview } from '../../webview/bridges/workspace-approval';

const panel = mountWorkspaceApprovalPanel(createWorkspaceApprovalReview());
const el = name => document.getElementById('workspace-approval-' + name);
const refresh = el('refresh'), select = el('select'), notice = el('notice');
const preview = el('text'), allow = el('allow'), deny = el('deny');
const require = condition => { if (!condition) throw Error('fixture assertion'); };
const until = async predicate => {
  const end = performance.now() + 4500;
  while (!predicate()) {
    if (performance.now() >= end) throw Error('fixture deadline');
    await new Promise(resolve => setTimeout(resolve, 15));
  }
};
const fail = stage => location.replace('tauri://localhost/approval-fail-' + stage);
const post = (path, body) => fetch(path, {
  method: 'POST', cache: 'no-store', credentials: 'omit',
  ...(body ? { headers: { 'Content-Type': 'text/plain' }, body } : {}),
});
const choose = text => {
  for (const value of [...select.options].map(o => o.value).filter(Boolean)) {
    select.value = value;
    select.dispatchEvent(new Event('change'));
    if (preview.textContent === 'local__read: ' + text) {
      require(!allow.disabled && !deny.disabled);
      require(preview.children.length === 0);
      return;
    }
  }
  throw Error('fixture selection');
};
const read = async count => {
  require(!refresh.disabled);
  refresh.click();
  await until(() => !refresh.disabled && select.options.length === count + 1 &&
    (count ? notice.textContent.startsWith('Select a request') :
      notice.textContent === 'No workspace requests awaiting approval.'));
  require(select.value === '' && allow.disabled && deny.disabled);
  require(preview.textContent === '');
};
const decide = async (button, expected) => {
  button.click();
  await until(() => !refresh.disabled && notice.textContent.startsWith(expected));
  require(allow.disabled && deny.disabled && select.value === '');
};
const prepare = () => invoke('prepare_workspace_approvals');
const redeem = ticket => fetch('security-agent-file://localhost/approval', {
  method: 'POST', credentials: 'omit', cache: 'no-store',
  headers: { 'Content-Type': 'text/plain' }, body: ticket,
});

window.startApprovalProbe = async () => {
  let stage = 'panel-initial';
  try {
    require(allow.disabled && deny.disabled && select.value === '');
    stage = 'panel-dormant';
    refresh.click();
    await until(() => !refresh.disabled && notice.textContent.startsWith('Workspace unavailable or inactive.'));
    require(allow.disabled && deny.disabled && select.options.length === 1);
    require((await post('/approval-probe-activate')).ok);
    stage = 'panel-allow';
    await read(3);
    choose('synthetic approval <b>literal</b>');
    await decide(allow, 'Workspace request approved once.');
    stage = 'panel-deny';
    await read(2);
    choose('synthetic approval preview deny');
    // Fixture shim delays the actual second native acknowledgement, not the Rust decision.
    deny.click();
    await until(() => notice.textContent.startsWith('Workspace decision acknowledgment unknown.'));
    require(refresh.disabled && allow.disabled && deny.disabled);
    await until(() => !refresh.disabled);
    require(notice.textContent.startsWith('Workspace decision acknowledgment unknown.'));
    require(allow.disabled && deny.disabled && select.value === '');
    stage = 'panel-rotate';
    await read(1);
    choose('synthetic approval preview rotate');
    require((await post('/approval-probe-rotate')).ok);
    await decide(allow, 'Workspace request expired or no longer pending.');
    stage = 'panel-empty';
    await read(0);
    stage = 'panel-reload-save';
    // A retained ticket is needed to independently prove the native reload
    // fence, not to make a UI decision. All decisions above use actual DOM.
    const ticket = await prepare();
    require((await post('/approval-probe-save', ticket)).ok);
    location.reload();
  } catch (_) { fail(stage); }
};
window.finishApprovalProbe = async ticket => {
  let stage = 'panel-reload-ticket';
  try {
    const result = await redeem(ticket);
    require(result.status === 403 && (await result.json()).error === 'Approval context changed');
    stage = 'panel-reload-ui';
    refresh.click();
    await until(() => !refresh.disabled && notice.textContent.startsWith('Workspace unavailable or inactive.'));
    require(allow.disabled && deny.disabled && select.options.length === 1);
    panel.dispose();
    location.replace('tauri://localhost/approval-pass');
  } catch (_) { fail(stage); }
};
