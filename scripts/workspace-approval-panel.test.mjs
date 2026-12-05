import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
const load = async path => {
  const source = await readFile(path, 'utf8');
  const js = ts.transpileModule(source, { compilerOptions: {
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022,
  }}).outputText;
  return import('data:text/javascript;charset=utf-8,' + encodeURIComponent(js));
};
const { mountWorkspaceApprovalPanel } = await load('webview/pages/workspace-approval-panel.ts');
const { WorkspaceApprovalReview, WorkspaceApprovalSnapshot } = await load('webview/bridges/approval-inbox.ts');
const ticket = '00000000-0000-4000-8000-000000000001';
const token = '00000000-0000-4000-8000-000000000002';
const a = { id: '00000000-0000-4000-8000-000000000003', tool: 'local__read', preview: '<b>literal</b>' };
const b = { ...a, id: '00000000-0000-4000-8000-000000000004', preview: 'second' };
const read = signal => WorkspaceApprovalSnapshot.read(async () => ticket, async () =>
  new Response(JSON.stringify({ requests: [a,b], decision_token: token })), signal);
const settle = () => new Promise(resolve => setImmediate(resolve));
class Element extends EventTarget {
  disabled = false; value = ''; textContent = ''; children = [];
  replaceChildren(...children) { this.children = children; }
  set innerHTML(_) { assert.fail('must render literal text'); }
  click() { this.dispatchEvent(new Event('click')); }
  choose(id) { this.value = id; this.dispatchEvent(new Event('change')); }
}
function fixture(reader = read, sender = async () => true) {
  const doc = new EventTarget();
  doc.hidden = false;
  const nodes = Object.fromEntries(['select','refresh','notice','text','allow','deny'].map(x => [x,new Element()]));
  doc.getElementById = id => nodes[id.replace('workspace-approval-', '')];
  doc.createElement = () => new Element();
  const host = new EventTarget();
  let now = 0, wall = 100, next = 0;
  const timers = new Map();
  const clock = { now: () => now, wall: () => wall,
    schedule: fn => { timers.set(++next, fn); return next; },
    cancel: id => timers.delete(id) };
  const review = new WorkspaceApprovalReview(reader, sender);
  const panel = mountWorkspaceApprovalPanel(review, doc, host, clock);
  return { nodes, doc, host, review, panel, timers,
    advance: (ms, wallMs = ms) => { now += ms; wall += wallMs; },
    tick: () => { for (const [id, fn] of [...timers]) { timers.delete(id); fn(); } } };
}

test('separate panel requires explicit selection and renders literal preview, no automatic next approval', async () => {
  const calls = [];
  const f = fixture(read, async (...args) => { calls.push(args); return true; });
  const n = f.nodes;
  assert.equal(n.allow.disabled,true);
  n.refresh.click(); await settle();
  assert.equal(n.select.children.length,3);
  assert.equal(n.allow.disabled,true);
  n.select.choose(a.id);
  assert.equal(n.text.textContent, 'local__read: <b>literal</b>');
  n.allow.click(); await settle();
  assert.deepEqual(calls, [[token,a.id,true]]);
  assert.match(n.notice.textContent,/approved once/);
  assert.equal(n.allow.disabled,true);
  n.deny.click(); await settle();
  assert.equal(calls.length,1);
  n.refresh.click(); await settle();
  assert.equal(n.select.value,'');
  n.select.choose(b.id); n.deny.click(); await settle();
  assert.deepEqual(calls[1],[token,b.id,false]);
});

test('delayed timer or sleep never permits a click after the presentation deadline', async () => {
  for (const [mono, wall] of [[25000,25000],[1,25000],[1,-1]]) {
    const f = fixture(read, () => assert.fail('expired decision'));
    f.nodes.refresh.click(); await settle();
    f.nodes.select.choose(a.id);
    f.advance(mono,wall);
    f.nodes.allow.click(); await settle();
    assert.equal(f.nodes.allow.disabled,true);
    assert.match(f.nodes.notice.textContent,/unavailable/);
  }
});

test('read deadline and late snapshot retain in-flight slot until underlying read settles', async () => {
  let resolve, reads = 0;
  const f = fixture(() => { reads++; return new Promise(r => { resolve=r; }); });
  f.nodes.refresh.click();
  f.advance(3000); f.tick();
  assert.equal(f.nodes.refresh.disabled,true);
  f.nodes.refresh.click();
  assert.equal(reads,1);
  const late = await read(undefined);
  resolve(late); await settle();
  assert.equal(f.nodes.select.children.length,1);
  assert.deepEqual(late.entries,[]);
  assert.equal(f.nodes.refresh.disabled,false);
});

test('decision deadline and context change suppress late success; disposal is terminal', async () => {
  for (const invalidate of [f => { f.advance(3000); f.tick(); }, f => f.panel.invalidate()]) {
    let finish, calls = 0;
    const f = fixture(read, () => { calls++; return new Promise(r => { finish=r; }); });
    f.nodes.refresh.click(); await settle();
    f.nodes.select.choose(a.id); f.nodes.allow.click();
    invalidate(f);
    assert.match(f.nodes.notice.textContent,/unknown/);
    f.nodes.refresh.click(); f.nodes.deny.click();
    assert.equal(calls,1);
    finish(true); await settle();
    assert.match(f.nodes.notice.textContent,/unknown/);
    assert.equal(f.nodes.refresh.disabled,false);
    f.host.dispatchEvent(new Event('pagehide'));
    f.nodes.refresh.click();
    assert.equal(f.nodes.refresh.disabled,true);
    assert.equal(f.timers.size,0);
  }
});

test('dormant and empty snapshots are distinct; hidden document withdraws review', async () => {
  const inactive = fixture(async () => { throw Error('private'); });
  inactive.nodes.refresh.click(); await settle();
  assert.match(inactive.nodes.notice.textContent,/inactive/);
  assert.doesNotMatch(inactive.nodes.notice.textContent,/private/);
  const empty = fixture(signal => WorkspaceApprovalSnapshot.read(async () => ticket, async () =>
    new Response(JSON.stringify({ requests: [], decision_token: null })), signal));
  empty.nodes.refresh.click(); await settle();
  assert.match(empty.nodes.notice.textContent,/No workspace requests/);
  const f = fixture(read, () => assert.fail());
  f.nodes.refresh.click(); await settle();
  f.nodes.select.choose(a.id);
  f.doc.hidden = true; f.doc.dispatchEvent(new Event('visibilitychange'));
  f.nodes.allow.click();
  assert.equal(f.nodes.allow.disabled,true);
});

test('production mounts one dedicated owner without removing legacy inbox or exposing global bridge', async () => {
  const app = await readFile('webview/pages/app.ts','utf8');
  const html = await readFile('webview/index.html','utf8');
  const panel = await readFile('webview/pages/workspace-approval-panel.ts','utf8');
  assert.match(app,/mountWorkspaceApprovalPanel\(createWorkspaceApprovalReview\(\)\)/);
  assert.match(app,/mountApprovalInbox\(\)/);
  assert.match(html,/id="workspace-approval-select"/);
  assert.match(html,/id="approval-select"/);
  assert.doesNotMatch(panel,/innerHTML|setInterval|respond_approval|window\.LumoConnectors/);
});


test('workspace wake hints preserve selected review and never trigger an automatic read or decision', async () => {
  let reads = 0, decisions = 0;
  const f = fixture(signal => { reads++; return read(signal); }, async () => { decisions++; return true; });
  const n = f.nodes;
  f.panel.wakeHint();
  assert.match(n.refresh.textContent, /check for updates/);
  assert.equal(reads, 0);
  n.refresh.click(); await settle();
  assert.doesNotMatch(n.refresh.textContent, /check for updates/);
  n.select.choose(a.id);
  const optionsBeforeHint = [...n.select.children];
  f.panel.wakeHint(); f.panel.wakeHint();
  assert.equal(n.select.children.length, optionsBeforeHint.length);
  optionsBeforeHint.forEach((option, index) => assert.equal(n.select.children[index], option));
  assert.equal(n.select.value, a.id);
  assert.equal(n.text.textContent, 'local__read: <b>literal</b>');
  assert.equal(n.allow.disabled, false);
  assert.equal(reads, 1);
  assert.equal(decisions, 0);
  n.allow.click(); await settle();
  assert.equal(decisions, 1);
  assert.match(n.notice.textContent, /approved once/);
  assert.match(n.refresh.textContent, /check for updates/);
  f.host.dispatchEvent(new Event('pagehide'));
  f.panel.wakeHint();
  assert.doesNotMatch(n.refresh.textContent, /check for updates/);
});

test('wake hint during an outstanding read survives its response', async () => {
  let finish, reads = 0;
  const f = fixture(() => { reads++; return new Promise(r => { finish = r; }); });
  f.nodes.refresh.click();
  f.panel.wakeHint();
  finish(await read(undefined)); await settle();
  assert.equal(reads, 1);
  assert.match(f.nodes.refresh.textContent, /check for updates/);
  assert.equal(f.nodes.select.value, '');
  assert.equal(f.nodes.allow.disabled, true);
});

test('production event listener ignores payload and unregisters after document disposal', async () => {
  const app = await readFile('webview/pages/app.ts', 'utf8');
  assert.match(app, /listen\('security-agent:\/\/workspace-approval', \(\) =>/);
  assert.match(app, /if \(!workspaceListenerDisposed\) workspacePanel\.wakeHint\(\)/);
  assert.match(app, /if \(workspaceListenerDisposed\) unlisten\(\)/);
  assert.match(app, /unlistenWorkspace\?\.\(\)/);
});
