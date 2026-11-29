import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const source = await readFile('webview/bridges/approval-inbox.ts', 'utf8');
const js = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 },
}).outputText;
const { WorkspaceApprovalReview, WorkspaceApprovalSnapshot } =
  await import('data:text/javascript;charset=utf-8,' + encodeURIComponent(js));
const ticket = '00000000-0000-4000-8000-000000000001';
const token = '00000000-0000-4000-8000-000000000002';
const a = { id: '00000000-0000-4000-8000-000000000003', tool: 'local__read', preview: 'first' };
const b = { ...a, id: '00000000-0000-4000-8000-000000000004', preview: 'second' };
const read = (signal, requests = [a, b]) => WorkspaceApprovalSnapshot.read(
  async () => ticket, async () => new Response(JSON.stringify({
    requests, decision_token: requests.length ? token : null,
  })), signal);
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};

test('fresh snapshot requires explicit selection and one decision; no automatic advance', async () => {
  const calls = [];
  const review = new WorkspaceApprovalReview(read, async (...args) => {
    calls.push(args); return true;
  });
  assert.equal(await review.refresh(), true);
  assert.equal(review.available, true);
  assert.equal(review.current, null);
  assert.equal(await review.respond(true), 'unavailable');
  review.select(ticket);
  assert.equal(review.current, null);
  review.select(a.id);
  const copy = review.current;
  copy.id = b.id;
  assert.equal(review.current.id, a.id);
  assert.equal(await review.respond(true), 'accepted');
  assert.deepEqual(calls, [[token, a.id, true]]);
  assert.equal(review.available, false);
  assert.equal(await review.respond(false), 'unavailable');
  assert.equal(await review.refresh(), true);
  assert.equal(review.current, null);
  review.select(b.id);
  assert.equal(await review.respond(false), 'accepted');
  assert.deepEqual(calls[1], [token, b.id, false]);
});

test('overlapping refresh invalidates old UI but cannot start another native request', async () => {
  const pending = deferred();
  let reads = 0;
  let captured;
  const review = new WorkspaceApprovalReview(signal => {
    reads++; captured = signal; return pending.promise;
  }, () => assert.fail('unexpected decision'));
  const first = review.refresh();
  assert.equal(review.busy, true);
  assert.equal(await review.refresh(), false);
  assert.equal(captured.aborted, true);
  assert.equal(reads, 1);
  review.select(a.id);
  assert.equal(await review.respond(true), 'unavailable');
  // Simulate an underlying response ignoring the aborted signal.
  const late = await read(undefined);
  pending.resolve(late);
  assert.equal(await first, false);
  assert.equal(review.available, false);
  assert.deepEqual(late.entries, []);
  assert.equal(review.busy, false);
});

test('deadline invalidates UI during native decision; late true is unknown, no overlap', async () => {
  const pending = deferred();
  let calls = 0;
  const review = new WorkspaceApprovalReview(read, () => { calls++; return pending.promise; });
  await review.refresh();
  review.select(a.id);
  const decision = review.respond(true);
  assert.equal(review.busy, true);
  assert.equal(await review.respond(false), 'unavailable');
  review.invalidate();
  assert.equal(review.available, false);
  assert.equal(await review.refresh(), false);
  assert.equal(calls, 1);
  pending.resolve(true);
  assert.equal(await decision, 'unknown');
  assert.equal(review.busy, false);
  assert.equal(await review.refresh(), true);
  assert.equal(review.current, null);
});

test('changed preview, empty snapshot, read rejection, decision failure and disposal fail closed', async () => {
  let entries = [a];
  let failRead = false;
  let failDecision = false;
  const review = new WorkspaceApprovalReview(
    signal => failRead ? Promise.reject(Error('private')) : read(signal, entries),
    async () => { if (failDecision) throw Error('private'); return false; });
  await review.refresh();
  review.select(a.id);
  entries = [{ ...a, preview: 'changed' }];
  await review.refresh();
  assert.equal(review.current, null);
  review.select(a.id);
  assert.equal(review.current.preview, 'changed');
  assert.equal(await review.respond(true), 'expired');
  await review.refresh();
  review.select(a.id);
  failDecision = true;
  assert.equal(await review.respond(true), 'unknown');
  entries = [];
  await review.refresh();
  assert.deepEqual(review.entries, []);
  failRead = true;
  assert.equal(await review.refresh(), false);
  assert.equal(review.available, false);
  review.dispose();
  assert.equal(await review.refresh(), false);
  assert.equal(await review.respond(true), 'unavailable');
});

test('dispose during read permanently rejects late snapshot', async () => {
  const pending = deferred();
  const review = new WorkspaceApprovalReview(() => pending.promise, () => assert.fail());
  const started = review.refresh();
  review.dispose();
  const snapshot = await read(undefined);
  pending.resolve(snapshot);
  assert.equal(await started, false);
  assert.deepEqual(snapshot.entries, []);
  assert.equal(await review.refresh(), false);
});

test('dedicated adapter binds only exact native workspace commands, not the legacy bridge', async () => {
  const adapter = await readFile('webview/bridges/workspace-approval.ts', 'utf8');
  assert.match(adapter, /invoke<unknown>\('prepare_workspace_approvals'\)/);
  assert.match(adapter, /invoke<unknown>\('respond_workspace_approval', \{ decisionToken, id, allow \}\)/);
  assert.doesNotMatch(adapter, /'respond_approval'|'list_pending_approvals'|window\.LumoConnectors/);
});

test('non-boolean acknowledgement is unknown, not confirmed expiration', async () => {
  for (const value of [undefined, null, 'true', 1]) {
    const review = new WorkspaceApprovalReview(read, async () => value);
    await review.refresh();
    review.select(a.id);
    assert.equal(await review.respond(true), 'unknown');
    assert.equal(review.available, false);
  }
});
