export interface JudgeHealth {
  configured: boolean
  connected: boolean
  baseUrl?: string
  version?: string
  identityPub?: string
  network?: string
  policyGate?: boolean
  policyShard?: string
  error?: string
}

export interface HealthResponse {
  ok: boolean
  app: string
  version: string
  network: string
  identityPub: string
  dataDir: string
  judge: JudgeHealth
}

export interface WalletSummary {
  network: string
  identityPub: string
  address: string
  balanceSats: number
}

export interface SpaceSummary {
  repo: string
  branch: string
  branches?: string[]
  headCommit?: string
  commitCount: number
  fileCount: number
  fragmentCount: number
  receiptCount: number
  anchorCount: number
  settledAnchors: number
  headAnchorTxid?: string
  updatedAt: number
  latestMessage?: string
  state: 'active' | 'paused' | 'archived' | string
}

export interface RecalledNote {
  shard: string
  seq: number
  path?: string
  commitHash?: string
  text: string
  hdp: string
  leaf: string
  level: number
  class: string
  public?: boolean
  anchorTxid?: string
  anchorState?: string
  createdAt: number
}

export interface CommitEntry {
  commitHash: string
  repo: string
  branch: string
  seq?: number
  treeHash: string
  mpeRoot: string
  authorPub: string
  modelId: string
  message: string
  timestamp: number
  anchorTxid?: string
}

export interface ClientStatus {
  id: string
  label: string
  tier: string
  tierLabel: string
  summary: string
  configPath: string
  detected: boolean
  binaryFound?: boolean
  docked: boolean
  oneClick: boolean
  requiresRestart?: boolean
  health?: string
  issues?: string[]
  note?: string
}

export interface ApplyResult {
  client: string
  label: string
  level: string
  changed: boolean
  requiresRestart?: boolean
  files?: string[]
  notes?: string[]
  error?: string
}

export interface AccessLogEntry {
  id: number
  ts: number
  client: string
  op: string
  shard: string
  seq?: number
  tool?: string
  receipt?: string
}

export interface TraceView {
  seq: number
  leaf: string
  level: number
  anchorTxid?: string
  transition: {
    version?: number
    kind?: string
    agentPub?: string
    prevHash?: string
    action?: string
    toolName?: string
    timestamp?: number
  }
  payload?: string
}

export interface VerifyResult {
  ok: boolean
  kind: string
  verdict: string
  reason?: string
  truthNote: string
  archiveReport?: {
    ok: boolean
    space?: string
    branch?: string
    headCommit?: string
    fileCount?: number
    commitCount?: number
    anchorState?: string
    errors?: string[]
  }
  receiptVerify?: {
    ok: boolean
    verdict: string
    reason?: string
    claimsVerified?: number
    anchorTxid?: string
  }
  embeddedReceipts?: Array<{
    kind: string
    token: string
    line: number
  }>
}

export interface AdjudicateResponse {
  verdict: string
  receiptToken?: string
  proofToken?: string
  verifyUrl?: string
  reason?: string
  truthNote?: string
}

export function privacyLabel(level: number, isPublic?: boolean): { label: string; kind: 'vault' | 'ok' | 'neutral' } {
  if (level >= 80) return { label: 'Locked Vault (L80)', kind: 'vault' }
  if (isPublic || level === 0) return { label: 'Public (L0)', kind: 'ok' }
  return { label: `Private (L${level})`, kind: 'neutral' }
}

export function shortHash(value?: string, len = 12): string {
  if (!value) return '—'
  return value.length <= len ? value : `${value.slice(0, len)}…`
}

export function formatTime(unixSec?: number): string {
  if (!unixSec) return '—'
  const ms = unixSec > 1e12 ? unixSec : unixSec * 1000
  return new Date(ms).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

async function jsonReq<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  const text = await resp.text()
  let data: unknown = {}
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      throw new Error(`HTTP ${resp.status}: ${text.slice(0, 200)}`)
    }
  }
  if (!resp.ok) {
    const msg = (data as { error?: string })?.error || `HTTP ${resp.status}`
    throw new Error(msg)
  }
  return data as T
}

export const api = {
  health: () => jsonReq<HealthResponse>('/v1/health'),
  wallet: () => jsonReq<WalletSummary>('/v1/wallet'),
  listSpaces: () => jsonReq<{ spaces: SpaceSummary[] }>('/v1/spaces'),
  listNotes: (space: string, q = '') => {
    const qs = new URLSearchParams()
    if (q.trim()) qs.set('q', q.trim())
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return jsonReq<{ space: string; notes: RecalledNote[] }>(`/v1/spaces/${encodeURIComponent(space)}/notes${suffix}`)
  },
  searchAll: (query: string, space = '') =>
    jsonReq<{ count: number; notes: RecalledNote[] }>('/v1/recall', {
      method: 'POST',
      body: JSON.stringify({
        space: space || undefined,
        query,
        limit: 50,
        allowUnanchoredDraft: true,
        includeLocked: true,
        ownerView: true,
      }),
    }),
  spaceCommits: (space: string) =>
    jsonReq<{ space: string; commits: CommitEntry[] }>(`/v1/spaces/${encodeURIComponent(space)}/commits`),
  setSpaceState: (space: string, state: string) =>
    jsonReq<{ ok: boolean }>(`/v1/spaces/${encodeURIComponent(space)}/state`, {
      method: 'POST',
      body: JSON.stringify({ state }),
    }),
  anchorSpace: (space: string) =>
    jsonReq<{ ok: boolean; anchor: Record<string, unknown> }>(`/v1/spaces/${encodeURIComponent(space)}/anchor`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  remember: (payload: { shard: string; path?: string; text: string; level: number; public?: boolean; message?: string }) =>
    jsonReq<Record<string, unknown>>('/v1/remember', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  syncWorkspace: (dir: string, space: string, branch = 'main') =>
    jsonReq<Record<string, unknown>>('/v1/sync', {
      method: 'POST',
      body: JSON.stringify({ dir, space, branch }),
    }),
  importSource: (source: string, space: string, dryRun = false) =>
    jsonReq<Record<string, unknown>>('/v1/import', {
      method: 'POST',
      body: JSON.stringify({ source, space, dryRun }),
    }),
  dockClients: () => jsonReq<{ clients: ClientStatus[] }>('/v1/dock/clients'),
  dockApply: (payload: { clients?: string[]; projectDir?: string; uninstall?: boolean; dryRun?: boolean }) =>
    jsonReq<{ results: ApplyResult[] }>('/v1/dock/apply', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  accessLog: (limit = 100) => jsonReq<{ entries: AccessLogEntry[] }>(`/v1/access-log?limit=${limit}`),
  traces: (space = '', limit = 50) => {
    const qs = new URLSearchParams({ limit: String(limit) })
    if (space) qs.set('space', space)
    return jsonReq<{ traces: TraceView[] }>(`/v1/traces?${qs.toString()}`)
  },
  verifyTokenOrMarkdown: (payload: { token?: string; markdown?: string }) =>
    jsonReq<VerifyResult>('/v1/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  verifyArchive: async (file: File): Promise<VerifyResult> => {
    const buf = await file.arrayBuffer()
    const resp = await fetch('/v1/verify/archive', {
      method: 'POST',
      headers: { 'Content-Type': 'application/zip' },
      body: buf,
    })
    const data = await resp.json()
    if (!resp.ok) {
      throw new Error(data?.error || `HTTP ${resp.status}`)
    }
    return data as VerifyResult
  },
  judgeStatus: () => jsonReq<JudgeHealth>('/v1/judge/status'),
  judgeSyncFacts: (filePath: string, shard: string, anchor = false) =>
    jsonReq<{ ok: boolean; extracted: unknown; result: unknown }>('/v1/judge/sync-facts', {
      method: 'POST',
      body: JSON.stringify({ filePath, shard, anchor }),
    }),
  judgeAdjudicate: (shard: string, queryAtom: string, prohibitionQueryAtom = '') =>
    jsonReq<AdjudicateResponse>('/v1/judge/adjudicate', {
      method: 'POST',
      body: JSON.stringify({
        shard,
        queryAtom,
        prohibitionQueryAtom: prohibitionQueryAtom || undefined,
      }),
    }),
}
