<script lang="ts">
  import { Activity, CheckCircle2, FolderGit2, Plug, RefreshCw, Terminal, Trash2 } from '@lucide/svelte'
  import { api, formatTime, shortHash, type AccessLogEntry, type ClientStatus, type TraceView } from '../lib/api'

  let { refreshTick = 0 }: { refreshTick?: number } = $props()

  let clients = $state<ClientStatus[]>([])
  let logs = $state<AccessLogEntry[]>([])
  let traces = $state<TraceView[]>([])
  let activityView = $state<'access' | 'traces'>('access')
  let projectDir = $state('.')
  let busyClient = $state<string | null>(null)
  let loading = $state(false)
  let notice = $state<{ kind: 'ok' | 'err'; text: string } | null>(null)

  async function loadAll() {
    loading = true
    try {
      const [cRes, lRes, tRes] = await Promise.all([api.dockClients(), api.accessLog(80), api.traces('', 40)])
      clients = cRes.clients ?? []
      logs = lRes.entries ?? []
      traces = tRes.traces ?? []
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      loading = false
    }
  }

  $effect(() => {
    void refreshTick
    void loadAll()
  })

  async function toggleClient(c: ClientStatus) {
    busyClient = c.id
    notice = null
    try {
      const res = await api.dockApply({ clients: [c.id], uninstall: c.docked })
      const first = res.results?.[0]
      if (first?.error) {
        notice = { kind: 'err', text: `${c.label}: ${first.error}` }
      } else {
        notice = {
          kind: 'ok',
          text: `${c.label} ${c.docked ? 'undocked' : 'docked'} cleanly.${first?.requiresRestart ? ' Restart the app to reload MCP.' : ''}`,
        }
      }
      await loadAll()
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      busyClient = null
    }
  }

  async function applyProjectMCP(e: Event) {
    e.preventDefault()
    if (!projectDir.trim()) return
    busyClient = '__project__'
    notice = null
    try {
      const res = await api.dockApply({ projectDir: projectDir.trim() })
      const first = res.results?.[0]
      if (first?.error) {
        notice = { kind: 'err', text: first.error }
      } else {
        notice = {
          kind: 'ok',
          text: `Registered "nektar-memory" in ${first?.files?.[0] ?? '.mcp.json'} (preserving any existing "nektar" Judge entry).`,
        }
      }
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      busyClient = null
    }
  }
</script>

<div class="flex flex-col gap-5">
  {#if notice}
    <div
      class="rounded-lg px-3.5 py-2.5 text-sm flex items-center justify-between border {notice.kind === 'ok'
        ? 'bg-[var(--ok-bg)] text-[var(--ok)] border-[var(--ok)]/30'
        : 'bg-[var(--err-bg)] text-[var(--err)] border-[var(--err)]/30'}"
    >
      <span>{notice.text}</span>
      <button class="text-xs underline ml-3 cursor-pointer" onclick={() => (notice = null)}>Dismiss</button>
    </div>
  {/if}

  <!-- Portable Project .mcp.json -->
  <section class="card p-4 flex flex-col gap-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div>
        <h2 class="text-sm font-semibold flex items-center gap-2">
          <FolderGit2 class="w-4 h-4 text-[var(--accent)]" />
          Portable Project Configuration (`.mcp.json`)
        </h2>
        <p class="text-xs text-[var(--ink-muted)] mt-0.5">
          Register <code class="font-mono">nektar-memory</code> inside any workspace's <code class="font-mono">.mcp.json</code> for universal MCP clients. Existing <code class="font-mono">nektar</code> Robot Judge entries are preserved side-by-side.
        </p>
      </div>
    </div>
    <form class="flex flex-wrap gap-2" onsubmit={applyProjectMCP}>
      <input class="input font-mono flex-1 min-w-[240px]" bind:value={projectDir} placeholder="Workspace directory path" required />
      <button type="submit" class="btn btn-primary" disabled={busyClient === '__project__'}>
        <Plug class="w-4 h-4" /> Write / Update .mcp.json
      </button>
    </form>
  </section>

  <!-- Universal Client Matrix -->
  <section class="card p-4 flex flex-col gap-3">
    <div class="flex items-center justify-between">
      <div>
        <h2 class="text-sm font-semibold flex items-center gap-2">
          <Plug class="w-4 h-4 text-[var(--accent)]" />
          Universal AI Tools &amp; Editors
        </h2>
        <p class="text-xs text-[var(--ink-muted)] mt-0.5">
          One-click MCP &amp; lifecycle hook setup across installed editors, CLIs, and desktop assistants.
        </p>
      </div>
      <button class="btn !text-xs" onclick={() => loadAll()} disabled={loading}>
        <RefreshCw class="w-3.5 h-3.5 {loading ? 'animate-spin' : ''}" /> Re-scan
      </button>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
      {#each clients as c (c.id)}
        <div class="card-subtle p-3.5 flex flex-col justify-between gap-3">
          <div class="flex flex-col gap-1.5">
            <div class="flex items-center justify-between gap-2">
              <span class="font-semibold text-sm">{c.label}</span>
              {#if c.docked}
                <span class="badge badge-ok"><CheckCircle2 class="w-3 h-3" /> Docked</span>
              {:else if c.detected}
                <span class="badge badge-warn">Detected</span>
              {:else}
                <span class="badge badge-neutral">Available</span>
              {/if}
            </div>
            <div class="text-xs text-[var(--ink-muted)]">{c.summary || c.tierLabel}</div>
            {#if c.configPath}
              <div class="text-[11px] font-mono text-[var(--ink-faint)] truncate" title={c.configPath}>
                {c.configPath}
              </div>
            {/if}
          </div>

          <div class="flex items-center justify-between gap-2 pt-1 border-t border-[var(--border)]">
            <span class="text-[11px] font-mono text-[var(--ink-faint)]">{c.tier}</span>
            {#if c.oneClick}
              <button
                class="btn !text-xs !py-1 {c.docked ? '' : 'btn-primary'}"
                onclick={() => toggleClient(c)}
                disabled={busyClient === c.id}
              >
                {#if c.docked}
                  <Trash2 class="w-3.5 h-3.5" /> Undock
                {:else}
                  <Plug class="w-3.5 h-3.5" /> Dock
                {/if}
              </button>
            {:else}
              <span class="text-[11px] text-[var(--ink-faint)]">Manual config</span>
            {/if}
          </div>
        </div>
      {/each}
    </div>
  </section>

  <!-- Access Log & Execution Traces -->
  <section class="card p-4 flex flex-col gap-3">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="flex items-center gap-2">
        <Activity class="w-4 h-4 text-[var(--accent)]" />
        <h2 class="text-sm font-semibold">Live Activity &amp; Provenance</h2>
      </div>
      <div class="inline-flex rounded-lg border border-[var(--border-strong)] p-0.5 bg-[var(--surface-subtle)]">
        <button
          class="px-3 py-1 text-xs font-medium rounded-md cursor-pointer {activityView === 'access'
            ? 'bg-[var(--surface)] text-[var(--ink)] shadow-xs'
            : 'text-[var(--ink-muted)]'}"
          onclick={() => (activityView = 'access')}
        >
          Local Access Log ({logs.length})
        </button>
        <button
          class="px-3 py-1 text-xs font-medium rounded-md cursor-pointer {activityView === 'traces'
            ? 'bg-[var(--surface)] text-[var(--ink)] shadow-xs'
            : 'text-[var(--ink-muted)]'}"
          onclick={() => (activityView = 'traces')}
        >
          0x02 Execution Traces ({traces.length})
        </button>
      </div>
    </div>

    {#if activityView === 'access'}
      {#if logs.length === 0}
        <p class="text-xs text-[var(--ink-muted)] py-4 text-center">No client reads or writes recorded yet.</p>
      {:else}
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs border-collapse">
            <thead>
              <tr class="border-b border-[var(--border)] text-[var(--ink-faint)]">
                <th class="py-2 pr-3 font-medium">Time</th>
                <th class="py-2 pr-3 font-medium">Client</th>
                <th class="py-2 pr-3 font-medium">Op</th>
                <th class="py-2 pr-3 font-medium">Space</th>
                <th class="py-2 font-medium">Tool</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-[var(--border)]">
              {#each logs as row (row.id)}
                <tr>
                  <td class="py-2 pr-3 text-[var(--ink-faint)] whitespace-nowrap">{formatTime(row.ts)}</td>
                  <td class="py-2 pr-3 font-mono">{row.client}</td>
                  <td class="py-2 pr-3"><span class="badge badge-neutral">{row.op}</span></td>
                  <td class="py-2 pr-3 font-medium">{row.shard}{row.seq ? `#${row.seq}` : ''}</td>
                  <td class="py-2 font-mono text-[var(--ink-muted)]">{row.tool || '—'}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    {:else if traces.length === 0}
      <p class="text-xs text-[var(--ink-muted)] py-4 text-center">No 0x02 execution traces recorded yet.</p>
    {:else}
      <div class="flex flex-col gap-2">
        {#each traces as tr (`${tr.seq}-${tr.leaf}`)}
          <div class="card-subtle p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div class="flex items-center gap-2 font-mono">
              <Terminal class="w-3.5 h-3.5 text-[var(--accent)]" />
              <span>#{tr.seq}</span>
              <span class="font-semibold">{tr.transition?.toolName || tr.transition?.action || 'trace'}</span>
              <span class="text-[var(--ink-faint)]">leaf {shortHash(tr.leaf, 12)}</span>
            </div>
            <div class="text-[var(--ink-faint)]">{formatTime(tr.transition?.timestamp)}</div>
          </div>
        {/each}
      </div>
    {/if}
  </section>
</div>
