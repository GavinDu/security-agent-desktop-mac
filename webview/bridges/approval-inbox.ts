import type { ApprovalEvent } from './connectors';

const MAX_PENDING = 32;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const same = (a: ApprovalEvent, b: ApprovalEvent): boolean =>
  a.id === b.id && a.tool === b.tool && a.preview === b.preview;

function parseSnapshot(value: unknown): ApprovalEvent[] | null {
  if (!Array.isArray(value) || value.length > MAX_PENDING) return null;
  const ids = new Set<string>();
  const items: ApprovalEvent[] = [];
  for (const item of value) {
    if (!item || typeof item !== 'object' ||
        typeof item.id !== 'string' || item.id.length !== 36 || !UUID.test(item.id) || ids.has(item.id) ||
        typeof item.tool !== 'string' || item.tool.length < 1 || item.tool.length > 64 || /[^A-Za-z0-9_-]/.test(item.tool) ||
        typeof item.preview !== 'string' || item.preview.length < 1 || item.preview.length > 8192 || /[^ -~]/.test(item.preview)) return null;
    ids.add(item.id);
    items.push({ id: item.id, tool: item.tool, preview: item.preview });
  }
  return items;
}

/** Backend snapshot is only a point-in-time readback, never a grant.
 * Selection is explicit, immutable by identity+preview, and never advances. */
export class ApprovalInbox {
  private items: ApprovalEvent[] = [];
  private selected: ApprovalEvent | null = null;
  private version = 0;
  private known = false;
  private responding = false;

  get available(): boolean { return this.known; }
  get busy(): boolean { return this.responding; }
  get entries(): ApprovalEvent[] { return this.items.map(item => ({ ...item })); }
  get current(): ApprovalEvent | null {
    return this.known && !this.responding && this.selected ? { ...this.selected } : null;
  }
  get selection(): string { return this.selected?.id ?? ''; }

  beginRead(): number { return this.version; }

  invalidate(): void {
    this.version += 1;
    this.known = false;
  }

  failRead(version: number): void {
    if (version !== this.version) return;
    this.invalidate();
    this.items = [];
    this.selected = null;
  }

  applyRead(version: number, value: unknown): boolean {
    if (version !== this.version || this.responding) return false;
    const items = parseSnapshot(value);
    if (!items) {
      this.failRead(version);
      return false;
    }
    if (this.selected && !items.some(item => same(item, this.selected!))) {
      this.selected = null;
    }
    this.items = items;
    this.known = true;
    return true;
  }

  select(id: string): void {
    if (!this.known || this.responding) return;
    this.selected = this.items.find(item => item.id === id) ?? null;
  }

  beginResponse(): ApprovalEvent | null {
    const current = this.current;
    if (!current) return null;
    this.responding = true;
    this.selected = null;
    this.invalidate();
    return current;
  }

  finishResponse(): void {
    this.responding = false;
    this.selected = null;
    this.items = [];
    this.invalidate();
  }
}

const WORKSPACE_APPROVAL = 'security-agent-file://localhost/approval';
const UNAVAILABLE = 'Workspace approval context changed';
const validUuid = (value: unknown): value is string =>
  typeof value === 'string' && value.length === 36 && UUID.test(value);

/** Staged transport: the token is private, tied to one native snapshot.
 * A caller must explicitly select a displayed ID; no legacy fallback. */
export class WorkspaceApprovalSnapshot {
  private readonly remaining: Map<string, ApprovalEvent>;
  private active = true;
  private responding = false;

  private constructor(
    private readonly token: string | null,
    items: ApprovalEvent[],
    private readonly signal?: AbortSignal,
  ) {
    this.remaining = new Map(items.map(item => [item.id, item]));
  }

  static async read(
    prepare: () => Promise<unknown>,
    fetchResponse: typeof fetch = fetch,
    signal?: AbortSignal,
  ): Promise<WorkspaceApprovalSnapshot> {
    try {
      if (signal?.aborted) throw new Error(UNAVAILABLE);
      const ticket = await prepare();
      if (signal?.aborted || !validUuid(ticket)) throw new Error(UNAVAILABLE);
      const response = await fetchResponse(WORKSPACE_APPROVAL, {
        method: 'POST',
        credentials: 'omit',
        cache: 'no-store',
        headers: { 'Content-Type': 'text/plain' },
        body: ticket,
        signal,
      });
      if (signal?.aborted || !response.ok) throw new Error(UNAVAILABLE);
      const value: unknown = await response.json();
      if (signal?.aborted || !value || typeof value !== 'object' ||
          !('requests' in value) || !('decision_token' in value)) throw new Error(UNAVAILABLE);
      const items = parseSnapshot(value.requests);
      const token = value.decision_token;
      if (!items || (items.length === 0 ? token !== null : !validUuid(token))) {
        throw new Error(UNAVAILABLE);
      }
      return new WorkspaceApprovalSnapshot(validUuid(token) ? token : null, items, signal);
    } catch {
      throw new Error(UNAVAILABLE);
    }
  }

  get entries(): ApprovalEvent[] {
    if (this.signal?.aborted) this.invalidate();
    return this.active ? Array.from(this.remaining.values(), item => ({ ...item })) : [];
  }

  invalidate(): void {
    this.active = false;
    this.remaining.clear();
  }

  async respond(
    id: string,
    allow: boolean,
    send: (token: string, id: string, allow: boolean) => Promise<unknown>,
  ): Promise<boolean> {
    if (this.signal?.aborted) this.invalidate();
    if (!this.active || this.responding || !this.token || !this.remaining.delete(id)) return false;
    this.responding = true;
    try {
      const acknowledged = await send(this.token, id, allow);
      if (acknowledged !== true || !this.active || this.signal?.aborted) {
        this.invalidate();
        return false;
      }
      return true;
    } catch {
      this.invalidate();
      throw new Error(UNAVAILABLE);
    } finally {
      this.responding = false;
    }
  }
}

export type WorkspaceDecisionResult = 'accepted' | 'expired' | 'unavailable' | 'unknown';

/** One review owner for a trusted document. Native IPC cannot be canceled
 * by JavaScript; a deadline/context change invalidates the UI immediately
 * but retains the in-flight slot until the underlying promise settles. */
export class WorkspaceApprovalReview {
  private snapshot: WorkspaceApprovalSnapshot | null = null;
  private selected: ApprovalEvent | null = null;
  private controller: AbortController | null = null;
  private generation = 0;
  private running = false;
  private closed = false;

  constructor(
    private readonly read: (signal: AbortSignal) => Promise<WorkspaceApprovalSnapshot>,
    private readonly send: (token: string, id: string, allow: boolean) => Promise<unknown>,
  ) {}

  get busy(): boolean { return this.running; }
  get available(): boolean { return !this.closed && !this.running && this.snapshot !== null; }
  get entries(): ApprovalEvent[] { return this.available ? this.snapshot!.entries : []; }
  get current(): ApprovalEvent | null {
    return this.available && this.selected ? { ...this.selected } : null;
  }

  /** Call on a deadline, document/account/root/peer change, or lost context.
   * Invalidation cannot reverse an already dispatched native decision. */
  invalidate(): void {
    this.generation += 1;
    this.controller?.abort();
    this.snapshot?.invalidate();
    this.snapshot = null;
    this.selected = null;
  }

  dispose(): void {
    this.closed = true;
    this.invalidate();
  }

  async refresh(): Promise<boolean> {
    if (this.closed) return false;
    // A refresh request always withdraws the previous presentation.
    // Do not queue another underlying operation while the first is live.
    this.invalidate();
    if (this.running) return false;
    this.running = true;
    const generation = this.generation;
    const controller = new AbortController();
    this.controller = controller;
    try {
      const snapshot = await this.read(controller.signal);
      if (this.closed || generation !== this.generation || controller.signal.aborted) {
        snapshot.invalidate();
        return false;
      }
      this.snapshot = snapshot;
      return true;
    } catch {
      if (generation === this.generation) this.invalidate();
      return false;
    } finally {
      this.controller = null;
      this.running = false;
    }
  }

  select(id: string): void {
    this.selected = this.entries.find(item => item.id === id) ?? null;
  }

  async respond(allow: boolean): Promise<WorkspaceDecisionResult> {
    const request = this.current;
    const snapshot = this.snapshot;
    if (!request || !snapshot) return 'unavailable';
    this.running = true;
    this.selected = null;
    const generation = this.generation;
    try {
      const accepted = await snapshot.respond(request.id, allow, async (token, id, decision) => {
        const acknowledged = await this.send(token, id, decision);
        if (typeof acknowledged !== 'boolean') throw new Error(UNAVAILABLE);
        return acknowledged;
      });
      if (generation !== this.generation || this.closed) return 'unknown';
      return accepted ? 'accepted' : 'expired';
    } catch {
      return 'unknown';
    } finally {
      // Every decision (even denial/error) requires fresh explicit review.
      this.invalidate();
      this.running = false;
    }
  }
}
