// integrations/openclaw/index.mjs — native OpenClaw `plugins.slots.memory`
// plugin for nektar Memory (:18422) & Rules (:18420).
// Zero external runtime dependencies; enforces loopback-only daemon endpoints.
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

const DEFAULT_MEMORY_PORTS = [18422, 18432]
const DEFAULT_JUDGE_PORTS = [18420, 18430]

export function isLoopbackUrl(raw) {
  if (!raw || typeof raw !== 'string') return false
  try {
    const u = new URL(raw)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false
    const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase()
    return host === '127.0.0.1' || host === 'localhost' || host === '::1'
  } catch {
    return false
  }
}

function readTextTrim(p) {
  if (!existsSync(p)) return undefined
  try {
    const v = readFileSync(p, 'utf8').trim()
    return v || undefined
  } catch {
    return undefined
  }
}

function readTokenForPort(home, port) {
  const isTest = String(port) === '18432' || String(port) === '18430'
  const net = isTest ? 'test' : 'main'
  const isJudge = String(port) === '18420' || String(port) === '18430'
  if (isJudge) {
    return (
      readTextTrim(join(home, '.nektar', net, 'http-token')) ??
      readTextTrim(join(home, '.nektar', net, 'operator-token'))
    )
  }
  return readTextTrim(join(home, '.nektar-memory', net, 'http-token'))
}

export async function discoverNektar(cfg, fetchImpl = fetch, opts = {}) {
  const home = opts.home ?? homedir()
  const explicitToken = (cfg?.token ?? process.env.NEKTAR_MEMORY_TOKEN ?? process.env.NEKTAR_HTTP_TOKEN ?? '').trim() || undefined
  const rawCandidates = [
    cfg?.url,
    process.env.NEKTAR_MEMORY_URL,
    process.env.NEKTAR_URL,
    ...DEFAULT_MEMORY_PORTS.map((p) => `http://127.0.0.1:${p}`),
    ...DEFAULT_JUDGE_PORTS.map((p) => `http://127.0.0.1:${p}`)
  ].filter(Boolean)

  const seen = new Set()
  for (const raw of rawCandidates) {
    const clean = String(raw).trim().replace(/\/+$/, '')
    if (!clean || seen.has(clean) || !isLoopbackUrl(clean)) continue
    seen.add(clean)
    const u = new URL(clean)
    const tok = explicitToken ?? readTokenForPort(home, u.port)
    try {
      const r = await fetchImpl(`${clean}/v1/health`, { signal: AbortSignal.timeout(500) })
      if (!r.ok) continue
      const body = await r.json().catch(() => ({}))
      if (body?.ok !== false) {
        const isJudge = u.port === '18420' || u.port === '18430'
        return { url: clean, token: tok, kind: isJudge ? 'judge' : 'memory' }
      }
    } catch {
      /* try next loopback daemon */
    }
  }
  return undefined
}

async function postJSON(baseUrl, token, path, body, timeoutMs = 4000, fetchImpl = fetch) {
  if (!isLoopbackUrl(baseUrl)) {
    throw new Error(`nektar: refusing non-loopback endpoint ${baseUrl}`)
  }
  const headers = { 'content-type': 'application/json' }
  if (token) headers.authorization = `Bearer ${token}`
  const r = await fetchImpl(`${baseUrl}${path}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body ?? {}),
    signal: AbortSignal.timeout(timeoutMs)
  })
  if (!r.ok) {
    const err = new Error(`nektar ${path} failed (HTTP ${r.status})`)
    err.status = r.status
    throw err
  }
  return await r.json()
}

export const NEKTAR_OPENCLAW_TOOL_DEFS = [
  {
    name: 'nektar_recall',
    path: '/v1/recall',
    description: 'Recall verified Public and Context Memory Fragments from local Nektar Immutable Memory (Vault secrets stay hidden).',
    parameters: {
      type: 'object',
      properties: {
        space: { type: 'string', description: 'Optional Space name; omit to search all active Spaces.' },
        query: { type: 'string', description: 'Search query.' },
        limit: { type: 'integer', description: 'Maximum fragments to return.' },
        includeGraph: { type: 'boolean', description: 'Include linked DAG edges (Refines, Supersedes, Contradicts).' },
        excludeStale: { type: 'boolean', description: 'Hide superseded or drifted fragments.' }
      }
    }
  },
  {
    name: 'nektar_remember',
    path: '/v1/remember',
    description: 'Commit an immutable Memory Fragment into local Nektar Immutable Memory (Context Access Level by default).',
    parameters: {
      type: 'object',
      properties: {
        space: { type: 'string', description: 'Target Space name (default: personal).' },
        text: { type: 'string', description: 'Fragment content to commit.' },
        zone: { type: 'string', enum: ['public', 'context', 'vault', 'working', 'locked'], description: 'Access Level (default: context).' },
        domain: { type: 'string', description: 'Optional topic domain tag.' },
        supersedes: { type: 'integer', description: 'Optional prior fragment #seq replaced by this commit.' }
      },
      required: ['text']
    }
  },
  {
    name: 'nektar_grounded_answer',
    path: '/v1/ground',
    description: 'Ground claims against verified memory notes and emit a signed nektarr1.* proof.',
    parameters: {
      type: 'object',
      properties: {
        claims: { type: 'array', items: { type: 'object' }, description: 'Claims with citations.' },
        allowUnanchoredDraft: { type: 'boolean' }
      },
      required: ['claims']
    }
  },
  {
    name: 'nektar_verify_receipt',
    path: '/v1/verify',
    description: 'Verify a nektarr1.* proof token locally.',
    parameters: {
      type: 'object',
      properties: {
        token: { type: 'string', description: 'Full nektarr1.* token.' }
      },
      required: ['token']
    }
  },
  {
    name: 'nektar_adjudicate',
    path: '/v1/judge/adjudicate',
    description: 'Evaluate a formal Rule query (PROVEN, DENIED, or UNPROVABLE).',
    parameters: {
      type: 'object',
      properties: {
        space: { type: 'string', description: 'Rules Space name.' },
        queryAtom: { type: 'string', description: 'Mangle query atom.' },
        prohibitionQueryAtom: { type: 'string', description: 'Optional base Public prohibition atom.' },
        queryFacts: { type: 'array', items: { type: 'string' } }
      },
      required: ['queryAtom']
    }
  }
]

export function register(api) {
  const cfg = api?.pluginConfig ?? {}
  for (const def of NEKTAR_OPENCLAW_TOOL_DEFS) {
    api?.registerTool?.({
      name: def.name,
      description: def.description,
      parameters: def.parameters,
      async execute(_id, params) {
        const target = await discoverNektar(cfg)
        if (!target) {
          throw new Error('nektar local daemon not reachable on loopback (:18422 / :18420)')
        }
        const payload = { ...(params ?? {}) }
        if (def.name === 'nektar_remember' && payload.space && !payload.shard) {
          payload.shard = payload.space
        }
        if (def.name === 'nektar_remember' && payload.zone) {
          payload.level = payload.zone === 'public' ? 0 : payload.zone === 'locked' ? 80 : 25
        }
        if (def.name === 'nektar_adjudicate' && payload.space && !payload.shard) {
          payload.shard = payload.space
        }
        const endpoint = target.kind === 'judge' && def.name === 'nektar_adjudicate' ? '/v1/tools/adjudicate' : def.path
        const result = await postJSON(target.url, target.token, endpoint, payload)
        return { content: [{ type: 'text', text: JSON.stringify(result) }] }
      }
    })
  }
}

export default { id: 'nektar-memory', name: 'Nektar Memory', register }
