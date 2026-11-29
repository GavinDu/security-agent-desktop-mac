import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const source = await readFile('webview/bridges/approval-inbox.ts', 'utf8');
const js = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 },
}).outputText;
const { WorkspaceApprovalSnapshot } = await import('data:text/javascript;charset=utf-8,' + encodeURIComponent(js));
const ticket = '00000000-0000-4000-8000-000000000001';
const token = '00000000-0000-4000-8000-000000000002';
const a = { id: '00000000-0000-4000-8000-000000000003', tool: 'local__read', preview: 'first' };
const b = { ...a, id: '00000000-0000-4000-8000-000000000004', preview: 'second' };
const payload = { requests: [a, b], decision_token: token };
const read = (value = payload, signal) => WorkspaceApprovalSnapshot.read(async () => ticket,
  async (url, options) => {
    assert.equal(url, 'security-agent-file://localhost/approval');
    assert.equal(options.method, 'POST');
    assert.equal(options.body, ticket);
    assert.equal(options.credentials, 'omit');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.signal, signal);
    return new Response(JSON.stringify(value));
  }, signal);

test('exact membership, immutable copy and at most one in-flight response', async () => {
  const snapshot = await read();
  assert.deepEqual(snapshot.entries, [a, b]);
  snapshot.entries[0].id = b.id;
  let complete;
  let calls = 0;
  const send = (t, id, allow) => {
    calls++;
    assert.equal(t, token);
    assert.equal(id, a.id);
    assert.equal(allow, true);
    return new Promise(resolve => { complete = resolve; });
  };
  assert.equal(await snapshot.respond(ticket, true, send), false);
  const first = snapshot.respond(a.id, true, send);
  assert.equal(await snapshot.respond(a.id, true, send), false);
  assert.equal(await snapshot.respond(b.id, false, send), false);
  complete(true);
  assert.equal(await first, true);
  assert.equal(await snapshot.respond(a.id, true, send), false);
  assert.equal(calls, 1);
  assert.equal(await snapshot.respond(b.id, false, async (t, id, allow) => {
    assert.deepEqual([t, id, allow], [token, b.id, false]);
    return true;
  }), true);
  assert.deepEqual(snapshot.entries, []);
});

test('invalid token, malformed requests and abort never produce a usable snapshot', async () => {
  for (const value of [
    null, { requests: [], decision_token: token }, { requests: [a], decision_token: null },
    { requests: [a, a], decision_token: token }, { requests: [a], decision_token: token + '\n' },
    { requests: [{ ...a, preview: 'x'.repeat(8193) }], decision_token: token },
  ]) {
    await assert.rejects(read(value), /Workspace approval context changed/);
  }
  assert.deepEqual((await read({ requests: [], decision_token: null })).entries, []);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(read(payload, controller.signal), /Workspace approval context changed/);
  const active = new AbortController();
  const snapshot = await read(payload, active.signal);
  active.abort();
  assert.deepEqual(snapshot.entries, []);
  assert.equal(await snapshot.respond(a.id, true, () => assert.fail('aborted')), false);
});

test('unknown acknowledgments and failed IPC require fresh review', async () => {
  for (const value of [false, undefined, 'true']) {
    const snapshot = await read();
    assert.equal(await snapshot.respond(a.id, true, async () => value), false);
    assert.equal(await snapshot.respond(b.id, true, () => assert.fail('invalidated')), false);
  }
  const snapshot = await read();
  await assert.rejects(snapshot.respond(a.id, true, async () => { throw Error('private'); }),
    /Workspace approval context changed/);
  assert.equal(await snapshot.respond(b.id, true, () => assert.fail('invalidated')), false);
  const pending = await read();
  let finish;
  const reply = pending.respond(a.id, true, () => new Promise(resolve => { finish = resolve; }));
  pending.invalidate();
  finish(true);
  assert.equal(await reply, false);
});

test('preparation and redemption errors are generic and never retried', async () => {
  let count = 0;
  await assert.rejects(WorkspaceApprovalSnapshot.read(async () => 'bad', () => assert.fail('invalid ticket')),
    /Workspace approval context changed/);
  await assert.rejects(WorkspaceApprovalSnapshot.read(async () => ticket, async () => {
    count++;
    return new Response('private', { status: 403 });
  }), /Workspace approval context changed/);
  assert.equal(count, 1);
});
