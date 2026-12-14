<script lang="ts">
  import { BookOpen, Moon, Plug, ShieldCheck, Sun, Wallet } from '@lucide/svelte'
  import { api, shortHash, type HealthResponse, type WalletSummary } from './lib/api'
  import SpacesTab from './components/SpacesTab.svelte'
  import AppsTab from './components/AppsTab.svelte'
  import VerifyJudgeTab from './components/VerifyJudgeTab.svelte'

  type TabID = 'spaces' | 'apps' | 'verify'

  let activeTab = $state<TabID>('spaces')
  let health = $state<HealthResponse | null>(null)
  let wallet = $state<WalletSummary | null>(null)
  let sseLive = $state(false)
  let refreshTick = $state(0)
  let theme = $state<'light' | 'dark'>(
    typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light',
  )

  function toggleTheme() {
    theme = theme === 'dark' ? 'light' : 'dark'
    document.documentElement.dataset.theme = theme
    document.documentElement.style.colorScheme = theme
    try {
      localStorage.setItem('nektar-memory.theme', theme)
    } catch {
      // ignore storage errors
    }
  }

  async function loadHeader() {
    try {
      const [h, w] = await Promise.all([api.health(), api.wallet()])
      health = h
      wallet = w
    } catch {
      // retry on next event
    }
  }

  $effect(() => {
    void loadHeader()
    if (typeof EventSource === 'undefined') return
    const es = new EventSource('/events')
    es.addEventListener('connected', () => {
      sseLive = true
    })
    es.onerror = () => {
      sseLive = false
    }
    es.onmessage = () => {
      refreshTick += 1
    }
    return () => {
      es.close()
    }
  })
</script>

<div class="min-h-screen flex flex-col">
  <header class="sticky top-0 z-20 border-b border-[var(--border)] bg-[var(--surface)]/92 backdrop-blur-sm">
    <div class="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3">
      <div class="flex items-center gap-3">
        <div
          class="w-8 h-8 rounded-lg bg-[var(--accent)] text-white flex items-center justify-center font-bold text-sm tracking-tight shadow-xs"
        >
          nm
        </div>
        <div>
          <div class="flex items-center gap-2">
            <h1 class="text-sm font-semibold m-0 tracking-tight">nektar-memory</h1>
            <span class="text-[11px] font-mono text-[var(--ink-faint)]">v{health?.version ?? '0.1.0'}</span>
          </div>
          <p class="text-[11px] text-[var(--ink-muted)] m-0">
            Universal Verifiable Markdown Memory · Git-DAG · Encrypted Vault · BSV Proofs
          </p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        {#if wallet}
          <div
            class="inline-flex items-center gap-1.5 text-xs px-2.5 py-1 rounded-full bg-[var(--surface-subtle)] border border-[var(--border)] font-mono"
            title={`Identity: ${wallet.identityPub}\nAddress: ${wallet.address}`}
          >
            <Wallet class="w-3.5 h-3.5 text-[var(--accent)]" />
            <span>{wallet.network}</span>
            <span class="text-[var(--ink-faint)]">·</span>
            <span>{wallet.balanceSats} sat</span>
          </div>
        {/if}

        <div class="badge {health?.judge?.connected ? 'badge-ok' : 'badge-neutral'}">
          {health?.judge?.connected ? 'Judge Linked' : 'Standalone'}
        </div>

        <div
          class="inline-flex items-center gap-1.5 text-[11px] text-[var(--ink-muted)] px-2 py-1"
          title={sseLive ? 'Live SSE stream connected' : 'Connecting to /events'}
        >
          <span class="w-2 h-2 rounded-full {sseLive ? 'bg-[var(--ok)]' : 'bg-[var(--ink-faint)]'}"></span>
          {sseLive ? 'Live' : 'Offline'}
        </div>

        <button class="btn !p-1.5" onclick={toggleTheme} aria-label="Toggle color theme" title="Toggle theme">
          {#if theme === 'dark'}
            <Sun class="w-4 h-4" />
          {:else}
            <Moon class="w-4 h-4" />
          {/if}
        </button>
      </div>
    </div>

    <!-- 3-Tab Navigation -->
    <nav class="max-w-7xl mx-auto px-4 sm:px-6 flex items-center gap-1 overflow-x-auto">
      <button
        class="inline-flex items-center gap-2 px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap {activeTab === 'spaces'
          ? 'border-[var(--accent)] text-[var(--ink)]'
          : 'border-transparent text-[var(--ink-muted)] hover:text-[var(--ink)]'}"
        onclick={() => (activeTab = 'spaces')}
      >
        <BookOpen class="w-3.5 h-3.5" />
        Spaces &amp; Markdown
      </button>
      <button
        class="inline-flex items-center gap-2 px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap {activeTab === 'apps'
          ? 'border-[var(--accent)] text-[var(--ink)]'
          : 'border-transparent text-[var(--ink-muted)] hover:text-[var(--ink)]'}"
        onclick={() => (activeTab = 'apps')}
      >
        <Plug class="w-3.5 h-3.5" />
        Connected Apps &amp; Activity
      </button>
      <button
        class="inline-flex items-center gap-2 px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap {activeTab === 'verify'
          ? 'border-[var(--accent)] text-[var(--ink)]'
          : 'border-transparent text-[var(--ink-muted)] hover:text-[var(--ink)]'}"
        onclick={() => (activeTab = 'verify')}
      >
        <ShieldCheck class="w-3.5 h-3.5" />
        Verify &amp; Judge Bridge
      </button>
    </nav>
  </header>

  <main class="max-w-7xl w-full mx-auto px-4 sm:px-6 py-5 flex-1">
    {#if activeTab === 'spaces'}
      <SpacesTab {refreshTick} />
    {:else if activeTab === 'apps'}
      <AppsTab {refreshTick} />
    {:else}
      <VerifyJudgeTab judgeHealth={health?.judge ?? null} />
    {/if}
  </main>

  <footer class="border-t border-[var(--border)] bg-[var(--surface)]/70 py-3 px-4 sm:px-6 text-[11px] text-[var(--ink-faint)]">
    <div class="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-2">
      <span>
        Proofs verify recorded + unaltered + existed by anchor time — never objective truth in the real world.
      </span>
      {#if health?.identityPub}
        <span class="font-mono">pubkey {shortHash(health.identityPub, 16)}</span>
      {/if}
    </div>
  </footer>
</div>
