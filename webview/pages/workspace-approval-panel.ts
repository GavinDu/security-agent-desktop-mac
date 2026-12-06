import type { WorkspaceApprovalReview } from '../bridges/approval-inbox';

const READ_MS = 3000;
const DECISION_MS = 3000;
const PRESENTATION_MS = 25000;

interface Clock {
  now(): number;
  wall(): number;
  schedule(fn: () => void, ms: number): number;
  cancel(id: number): void;
}

/** One document owns this panel. The native gate remains authoritative.
 * The wall clock is a conservative secondary fence for sleep/throttling:
 * a backwards wall-clock jump also withdraws the presentation. */
export function mountWorkspaceApprovalPanel(
  review: WorkspaceApprovalReview,
  doc: Document = document,
  host: Window = window,
  clock: Clock = {
    now: () => performance.now(),
    wall: () => Date.now(),
    schedule: (fn, ms) => host.setTimeout(fn, ms),
    cancel: id => host.clearTimeout(id),
  },
): { invalidate(): void; dispose(): void; wakeHint(): void } {
  const select = doc.getElementById('workspace-approval-select') as HTMLSelectElement;
  const refresh = doc.getElementById('workspace-approval-refresh') as HTMLButtonElement;
  const notice = doc.getElementById('workspace-approval-notice')!;
  const preview = doc.getElementById('workspace-approval-text')!;
  const allow = doc.getElementById('workspace-approval-allow') as HTMLButtonElement;
  const deny = doc.getElementById('workspace-approval-deny') as HTMLButtonElement;
  const listeners = new AbortController();
  let phase: 'idle' | 'read' | 'review' | 'decision' = 'idle';
  let generation = 0;
  let disposed = false;
  let refreshSuggested = false;
  let timer: number | undefined;
  let start = 0;
  let wall = 0;
  let budget = 0;

  function renderRefreshLabel(): void {
    refresh.textContent = refreshSuggested
      ? 'Refresh workspace approvals (check for updates)'
      : 'Refresh workspace approvals';
  }

  function render(): void {
    const entries = !disposed && phase === 'review' ? review.entries : [];
    const current = phase === 'review' && !disposed ? review.current : null;
    const option = (label: string, value: string) => {
      const item = doc.createElement('option');
      item.textContent = label;
      item.value = value;
      return item;
    };
    select.replaceChildren(option('Select a request to review', ''), ...entries.map(item =>
      option(item.tool + ' · ' + item.id, item.id)));
    select.value = current?.id ?? '';
    select.disabled = disposed || phase !== 'review' || !entries.length;
    refresh.disabled = disposed || review.busy;
    renderRefreshLabel();
    allow.disabled = deny.disabled = disposed || !current || review.busy;
    preview.textContent = current ? current.tool + ': ' + current.preview : '';
  }

  function clearTimer(): void {
    if (timer !== undefined) clock.cancel(timer);
    timer = undefined;
  }

  function expired(): boolean {
    const elapsed = clock.now() - start;
    const wallElapsed = clock.wall() - wall;
    return !Number.isFinite(elapsed) || !Number.isFinite(wallElapsed) ||
      elapsed < 0 || wallElapsed < 0 || elapsed >= budget || wallElapsed >= budget;
  }

  function invalidate(message = phase === 'decision'
    ? 'Workspace decision acknowledgment unknown. Refresh after it settles.'
    : 'Workspace review unavailable. Refresh to review again.'): void {
    generation += 1;
    clearTimer();
    review.invalidate();
    phase = 'idle';
    notice.textContent = message;
    render();
  }

  function check(): boolean {
    if (disposed || phase === 'idle') return false;
    if (!expired()) return true;
    invalidate();
    return false;
  }

  function arm(ms: number, origin = clock.now(), wallOrigin = clock.wall()): void {
    clearTimer();
    start = origin;
    wall = wallOrigin;
    budget = ms;
    const epoch = generation;
    const tick = () => {
      if (disposed || generation !== epoch) return;
      if (!check()) return;
      timer = clock.schedule(tick, Math.max(1, Math.min(
        budget - (clock.now() - start), budget - (clock.wall() - wall))));
    };
    tick();
  }

  async function read(): Promise<void> {
    if (disposed || review.busy || doc.hidden) return;
    refreshSuggested = false;
    invalidate();
    const epoch = generation;
    const origin = clock.now();
    const wallOrigin = clock.wall();
    phase = 'read';
    notice.textContent = 'Reading workspace approvals…';
    const operation = review.refresh();
    arm(READ_MS, origin, wallOrigin);
    render();
    const ok = await operation;
    if (disposed || epoch !== generation || !check()) {
      render();
      return;
    }
    if (!ok) {
      invalidate('Workspace unavailable or inactive. Refresh to check.');
      return;
    }
    phase = 'review';
    notice.textContent = review.entries.length
      ? 'Select a request and review its complete input.'
      : 'No workspace requests awaiting approval.';
    arm(PRESENTATION_MS, origin, wallOrigin);
    render();
  }

  async function decide(approved: boolean): Promise<void> {
    if (disposed || doc.hidden || phase !== 'review' || !check() || !review.current) return;
    const epoch = generation;
    phase = 'decision';
    notice.textContent = 'Waiting for native workspace acknowledgment…';
    const origin = clock.now();
    const wallOrigin = clock.wall();
    const operation = review.respond(approved);
    arm(DECISION_MS, origin, wallOrigin);
    render();
    const result = await operation;
    if (disposed || epoch !== generation || !check()) {
      render();
      return;
    }
    invalidate(result === 'accepted'
      ? approved ? 'Workspace request approved once. Refresh to review another.' : 'Workspace request denied.'
      : result === 'expired' ? 'Workspace request expired or no longer pending.'
      : 'Workspace decision acknowledgment unknown. Refresh to review again.');
  }

  const opts = { signal: listeners.signal };
  refresh.addEventListener('click', () => void read(), opts);
  select.addEventListener('change', () => {
    if (phase === 'review' && !doc.hidden && check()) review.select(select.value);
    render();
  }, opts);
  allow.addEventListener('click', () => void decide(true), opts);
  deny.addEventListener('click', () => void decide(false), opts);
  doc.addEventListener('visibilitychange', () => { if (doc.hidden) invalidate(); }, opts);
  function dispose(): void {
    if (disposed) return;
    disposed = true;
    refreshSuggested = false;
    listeners.abort();
    clearTimer();
    generation += 1;
    phase = 'idle';
    review.dispose();
    notice.textContent = 'Workspace review closed.';
    render();
  }
  host.addEventListener('pagehide', dispose, opts);
  render();
  return {
    invalidate: () => { if (!disposed) invalidate(); },
    dispose,
    // A wakeup is only a hint. Do not fetch, select, invalidate or decide.
    wakeHint: () => {
      if (disposed) return;
      refreshSuggested = true;
      renderRefreshLabel();
    },
  };
}

/** Own exactly one notification listener for this document. A delayed
 * registration must be disposed too; callbacks after disposal are inert.
 * No payload is exposed to the panel and manual refresh is always available. */
export function mountWorkspaceWakeHints(
  host: Pick<Window, 'addEventListener' | 'removeEventListener'>,
  register: (hint: () => void) => Promise<() => void>,
  onHint: () => void,
): () => void {
  let disposed = false;
  let unlisten: (() => void) | undefined;
  const release = (stop: () => void): void => {
    // Cleanup failure cannot restore the already closed callback fence.
    try { void Promise.resolve(stop()).catch(() => {}); } catch { /* best effort */ }
  };
  const dispose = (): void => {
    if (disposed) return;
    disposed = true;
    host.removeEventListener('pagehide', dispose);
    const stop = unlisten;
    unlisten = undefined;
    if (stop) release(stop);
  };
  host.addEventListener('pagehide', dispose, { once: true });
  void (async () => {
    try {
      const stop = await register(() => { if (!disposed) onHint(); });
      if (disposed) release(stop);
      else unlisten = stop;
    } catch {
      // Failed registration never disables the explicit refresh control.
      dispose();
    }
  })();
  return dispose;
}
