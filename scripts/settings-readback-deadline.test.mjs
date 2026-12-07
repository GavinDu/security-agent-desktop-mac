import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const source = await readFile(new URL('../webview/bridges/root-snapshot.ts', import.meta.url), 'utf8');
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
});
const { RootSnapshotCoordinator, withReadbackDeadline } =
  await import('data:text/javascript;base64,' + Buffer.from(outputText).toString('base64'));

test('timed out readback cannot restore roots; Clear and fresh retry remain safe', async () => {
  const coordinator = new RootSnapshotCoordinator();
  assert.equal(coordinator.applyRefresh(coordinator.beginRefresh(), ['/old'], 'old'), true);
  const stale = coordinator.beginRefresh();
  let resolveLate;
  const deferred = new Promise(resolve => { resolveLate = resolve; });
  assert.deepEqual(coordinator.snapshot(), []);
  assert.equal(coordinator.canWrite, false);
  await assert.rejects(withReadbackDeadline(deferred, 0), /pending or unknown/);
  assert.equal(coordinator.failRefresh(stale), true);
  assert.equal(coordinator.canRevoke, true);
  assert.equal(coordinator.startMutation(true), true);
  assert.equal(coordinator.startMutation(true), false);
  coordinator.finishMutation();
  const fresh = coordinator.beginRefresh();
  resolveLate(['/old']);
  assert.equal(coordinator.applyRefresh(stale, await deferred, 'old'), false);
  assert.equal(coordinator.applyRefresh(fresh, await withReadbackDeadline(Promise.resolve([])), 'new'), true);
  assert.equal(coordinator.snapshotRevision(), 'new');
  assert.deepEqual(coordinator.snapshot(), []);
});

test('production refresh uses deadline and clears stale displayed permissions before waiting', async () => {
  const app = await readFile(new URL('../webview/pages/app.ts', import.meta.url), 'utf8');
  assert.match(app, /configuredRoots = \[\];\s*el\('roots'\)\.textContent = 'Directory permissions pending confirmation\.';\s*try \{[\s\S]*?withReadbackDeadline\(Promise\.all/);
  assert.match(app, /rootSnapshots\.failRefresh\(rootEpoch\)/);
});
