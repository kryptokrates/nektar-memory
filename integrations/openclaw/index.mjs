// integrations/openclaw/index.mjs — native OpenClaw `plugins.slots.memory`
// plugin for nektar Shared Brain (:18422) & Immune System (:18420).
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
    description: 'Recall verified Public and Working Memory notes from the local Nektar Shared Brain (Locked Vault secrets stay hidden).',
    parameters: {
      type: 'object',
      properties: {
        space: { type: 'string', description: 'Optional Space name; omit to search all active Spaces.' },
        query: { type: 'string', description: 'Search query.' },
        limit: { type: 'integer', description: 'Maximum notes to return.' }
      }
    }
  },
  {
    name: 'nektar_remember',
    path: '/v1/remember',
    description: 'Save a verified Markdown note into the local Nektar Shared Brain (private Working Memory by default).',
    parameters: {
      type: 'object',
      properties: {
        shard: { type: 'string', description: 'Target Space name (default: personal).' },
        text: { type: 'string', description: 'Note content to save.' },
        path: { type: 'string', description: 'Optional relative Markdown path.' },
        public: { type: 'boolean', description: 'Set true only for Public notes safe to share.' }
      },
      required: ['text']
    }
  },
  {
    name: 'nektar_grounded_answer',
    path: '/v1/ground',
    description: 'Ground claims against verified memory notes and emit a signed nektarr1.* receipt.',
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
    description: 'Verify a nektarr1.* receipt token locally.',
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
    description: 'Evaluate a formal Immune System rule query (PROVEN, DENIED, or UNPROVABLE).',
    parameters: {
      type: 'object',
      properties: {
        shard: { type: 'string', description: 'Law Book shard name.' },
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
        const endpoint = target.kind === 'judge' && def.name === 'nektar_adjudicate' ? '/v1/tools/adjudicate' : def.path
        const result = await postJSON(target.url, target.token, endpoint, params ?? {})
        return { content: [{ type: 'text', text: JSON.stringify(result) }] }
      }
    })
  }
}

export default { id: 'nektar-memory', name: 'Nektar Shared Brain', register }
