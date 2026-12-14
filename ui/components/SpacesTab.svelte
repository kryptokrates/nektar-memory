<script lang="ts">
  import {
    Anchor,
    Archive,
    BookOpen,
    Download,
    FileCode2,
    FolderSync,
    GitCommitHorizontal,
    Lock,
    PauseCircle,
    PlayCircle,
    Plus,
    RefreshCw,
    Search,
    Upload,
  } from '@lucide/svelte'
  import { api, formatTime, privacyLabel, shortHash, type CommitEntry, type RecalledNote, type SpaceSummary } from '../lib/api'

  let { refreshTick = 0 }: { refreshTick?: number } = $props()

  let spaces = $state<SpaceSummary[]>([])
  let selectedSpace = $state<string>('')
  let notes = $state<RecalledNote[]>([])
  let commits = $state<CommitEntry[]>([])
  let viewMode = $state<'notes' | 'commits'>('notes')
  let searchQuery = $state('')
  let loading = $state(false)
  let actionBusy = $state(false)
  let notice = $state<{ kind: 'ok' | 'err'; text: string } | null>(null)

  // Quick action drawers
  let activeDrawer = $state<'none' | 'remember' | 'sync' | 'import'>('none')
  let noteSpace = $state('personal')
  let notePath = $state('notes/memo.md')
  let noteLevel = $state(20)
  let noteText = $state('')
  let syncDir = $state('.')
  let syncSpace = $state('workspace')
  let importSource = $state('')
  let importSpace = $state('personal')

  let activeSpaceObj = $derived(spaces.find((s) => s.repo === selectedSpace) ?? null)

  async function loadSpaces() {
    loading = true
    try {
      const res = await api.listSpaces()
      spaces = res.spaces ?? []
      if (!selectedSpace && spaces.length > 0) {
        selectedSpace = spaces[0].repo
      }
      if (selectedSpace) {
        await loadSpaceDetail(selectedSpace, searchQuery)
      } else {
        notes = []
        commits = []
      }
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      loading = false
    }
  }

  async function loadSpaceDetail(space: string, q = '') {
    try {
      const [nRes, cRes] = await Promise.all([
        q.trim() ? api.searchAll(q.trim(), space) : api.listNotes(space),
        api.spaceCommits(space),
      ])
      notes = nRes.notes ?? []
      commits = cRes.commits ?? []
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    }
  }

  $effect(() => {
    void refreshTick
    void loadSpaces()
  })

  async function selectSpace(repo: string) {
    selectedSpace = repo
    noteSpace = repo
    syncSpace = repo
    await loadSpaceDetail(repo, searchQuery)
  }

  async function runSearch(e: Event) {
    e.preventDefault()
    if (selectedSpace) {
      await loadSpaceDetail(selectedSpace, searchQuery)
    } else if (searchQuery.trim()) {
      const res = await api.searchAll(searchQuery.trim())
      notes = res.notes ?? []
    }
  }

  async function toggleSpaceState(nextState: 'active' | 'paused' | 'archived') {
    if (!selectedSpace) return
    actionBusy = true
    notice = null
    try {
      await api.setSpaceState(selectedSpace, nextState)
      notice = { kind: 'ok', text: `Space "${selectedSpace}" set to ${nextState}.` }
      await loadSpaces()
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      actionBusy = false
    }
  }

  async function anchorSelected() {
    if (!selectedSpace) return
    actionBusy = true
    notice = null
    try {
      const res = await api.anchorSpace(selectedSpace)
      const txid = String((res.anchor as { txid?: string; TxID?: string })?.txid ?? (res.anchor as { TxID?: string })?.TxID ?? '')
      notice = {
        kind: 'ok',
        text: txid ? `Anchored "${selectedSpace}" (tx ${shortHash(txid, 16)}).` : `Anchored "${selectedSpace}" cleanly.`,
      }
      await loadSpaces()
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      actionBusy = false
    }
  }

  async function submitNote(e: Event) {
    e.preventDefault()
    if (!noteText.trim()) return
    actionBusy = true
    notice = null
    try {
      const sp = noteSpace.trim() || 'personal'
      await api.remember({
        shard: sp,
        path: notePath.trim() || undefined,
        text: noteText,
        level: Number(noteLevel),
        public: Number(noteLevel) === 0,
      })
      noteText = ''
      activeDrawer = 'none'
      selectedSpace = sp
      notice = { kind: 'ok', text: `Committed note to "${sp}".` }
      await loadSpaces()
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      actionBusy = false
    }
  }

  async function submitSync(e: Event) {
    e.preventDefault()
    if (!syncDir.trim()) return
    actionBusy = true
    notice = null
    try {
      const sp = syncSpace.trim() || 'workspace'
      const rep = await api.syncWorkspace(syncDir.trim(), sp)
      activeDrawer = 'none'
      selectedSpace = sp
      const files = (rep as { files?: number; Files?: number }).files ?? (rep as { Files?: number }).Files ?? 0
      notice = { kind: 'ok', text: `Synced Markdown folder into "${sp}" (${files} files scanned).` }
      await loadSpaces()
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      actionBusy = false
    }
  }

  async function submitImport(e: Event) {
    e.preventDefault()
    if (!importSource.trim()) return
    actionBusy = true
    notice = null
    try {
      const sp = importSpace.trim() || 'personal'
      const rep = await api.importSource(importSource.trim(), sp, false)
      activeDrawer = 'none'
      selectedSpace = sp
      const count = (rep as { committed?: number; Committed?: number }).committed ?? (rep as { Committed?: number }).Committed ?? 0
      notice = { kind: 'ok', text: `Imported ${count} note(s) into "${sp}".` }
      await loadSpaces()
    } catch (e) {
      notice = { kind: 'err', text: (e as Error).message }
    } finally {
      actionBusy = false
    }
  }
</script>

<div class="grid grid-cols-1 gap-5 lg:grid-cols-[270px_1fr]">
  <!-- Spaces sidebar -->
  <aside class="card p-4 flex flex-col gap-3 h-fit">
    <div class="flex items-center justify-between">
      <h2 class="text-sm font-semibold tracking-tight flex items-center gap-2">
        <BookOpen class="w-4 h-4 text-[var(--accent)]" />
        Memory Spaces
      </h2>
      <button class="btn !px-2 !py-1" onclick={() => loadSpaces()} disabled={loading} title="Refresh spaces">
        <RefreshCw class="w-3.5 h-3.5 {loading ? 'animate-spin' : ''}" />
      </button>
    </div>

    <div class="flex flex-wrap gap-1.5">
      <button
        class="btn btn-primary !text-xs !py-1.5 flex-1"
        onclick={() => (activeDrawer = activeDrawer === 'remember' ? 'none' : 'remember')}
      >
        <Plus class="w-3.5 h-3.5" /> New Note
      </button>
      <button
        class="btn !text-xs !py-1.5"
        onclick={() => (activeDrawer = activeDrawer === 'sync' ? 'none' : 'sync')}
        title="Sync a local Markdown folder with AST section diffs"
      >
        <FolderSync class="w-3.5 h-3.5" /> Sync
      </button>
      <button
        class="btn !text-xs !py-1.5"
        onclick={() => (activeDrawer = activeDrawer === 'import' ? 'none' : 'import')}
        title="Import Markdown, text, or ChatGPT/Claude .zip"
      >
        <Upload class="w-3.5 h-3.5" /> Import
      </button>
    </div>

    {#if spaces.length === 0}
      <div class="card-subtle p-3 text-xs text-[var(--ink-muted)] leading-relaxed">
        No Spaces yet. Save your first note or sync a local Markdown folder to create a Git-versioned Space.
      </div>
    {:else}
      <div class="flex flex-col gap-1.5">
        {#each spaces as sp (sp.repo)}
          <button
            class="w-full text-left rounded-lg px-3 py-2.5 border transition-colors cursor-pointer {selectedSpace === sp.repo
              ? 'border-[var(--accent)] bg-[var(--accent-bg)]/45'
              : 'border-transparent hover:bg-[var(--surface-subtle)]'}"
            onclick={() => selectSpace(sp.repo)}
          >
            <div class="flex items-center justify-between gap-2">
              <span class="font-medium text-sm truncate">{sp.repo}</span>
              <span
                class="badge {sp.state === 'active'
                  ? 'badge-ok'
                  : sp.state === 'paused'
                    ? 'badge-warn'
                    : 'badge-neutral'}"
              >
                {sp.state || 'active'}
              </span>
            </div>
            <div class="mt-1 flex items-center gap-3 text-[11px] text-[var(--ink-muted)]">
              <span>{sp.fragmentCount} notes</span>
              <span>{sp.commitCount} commits</span>
              <span>{sp.anchorCount} anchors</span>
            </div>
          </button>
        {/each}
      </div>
    {/if}
  </aside>

  <!-- Main Workspace -->
  <section class="flex flex-col gap-4">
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

    {#if activeDrawer === 'remember'}
      <form class="card p-4 flex flex-col gap-3" onsubmit={submitNote}>
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold">Save Verifiable Markdown Note</h3>
          <button type="button" class="text-xs text-[var(--ink-muted)] cursor-pointer" onclick={() => (activeDrawer = 'none')}>
            Close
          </button>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
            Space
            <input class="input" bind:value={noteSpace} placeholder="personal" required />
          </label>
          <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
            Virtual Path
            <input class="input font-mono" bind:value={notePath} placeholder="notes/architecture.md" />
          </label>
          <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
            Privacy Tier
            <select class="select" bind:value={noteLevel}>
              <option value={20}>Private (L20 · AI readable)</option>
              <option value={80}>Locked Vault (L80 · Owner only)</option>
              <option value={0}>Public (L0 · Shareable)</option>
            </select>
          </label>
        </div>
        <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
          Markdown Content
          <textarea
            class="textarea font-mono min-h-[110px]"
            bind:value={noteText}
            placeholder="# Architecture Note&#10;Write Markdown here. Locked callouts (> [!LOCK]) are automatically siphoned to the L80 vault during folder sync."
            required
          ></textarea>
        </label>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn" onclick={() => (activeDrawer = 'none')}>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled={actionBusy}>Commit Note</button>
        </div>
      </form>
    {:else if activeDrawer === 'sync'}
      <form class="card p-4 flex flex-col gap-3" onsubmit={submitSync}>
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold">Sync Local Markdown Folder (AST Section Diffs + [!LOCK] Vault)</h3>
          <button type="button" class="text-xs text-[var(--ink-muted)] cursor-pointer" onclick={() => (activeDrawer = 'none')}>
            Close
          </button>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
            Local Folder Path
            <input class="input font-mono" bind:value={syncDir} placeholder="./docs" required />
          </label>
          <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
            Target Space
            <input class="input" bind:value={syncSpace} placeholder="workspace" required />
          </label>
        </div>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn" onclick={() => (activeDrawer = 'none')}>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled={actionBusy}>
            <FolderSync class="w-4 h-4" /> Run Markdown Sync
          </button>
        </div>
      </form>
    {:else if activeDrawer === 'import'}
      <form class="card p-4 flex flex-col gap-3" onsubmit={submitImport}>
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-semibold">Import Markdown, Text, or ChatGPT / Claude .zip</h3>
          <button type="button" class="text-xs text-[var(--ink-muted)] cursor-pointer" onclick={() => (activeDrawer = 'none')}>
            Close
          </button>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
            Source File Path (.md, .txt, .zip)
            <input class="input font-mono" bind:value={importSource} placeholder="C:\path\to\export.zip" required />
          </label>
          <label class="flex flex-col gap-1 text-xs text-[var(--ink-muted)]">
            Target Space
            <input class="input" bind:value={importSpace} placeholder="personal" required />
          </label>
        </div>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn" onclick={() => (activeDrawer = 'none')}>Cancel</button>
          <button type="submit" class="btn btn-primary" disabled={actionBusy}>Import</button>
        </div>
      </form>
    {/if}

    <!-- Space toolbar + search -->
    <div class="card p-4 flex flex-col gap-3">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div class="flex items-center gap-2">
            <h2 class="text-base font-semibold">{selectedSpace || 'All Spaces'}</h2>
            {#if activeSpaceObj}
              <span class="badge badge-neutral font-mono">{activeSpaceObj.branch || 'main'}</span>
              {#if activeSpaceObj.headCommit}
                <span class="text-xs font-mono text-[var(--ink-faint)]">HEAD {shortHash(activeSpaceObj.headCommit, 10)}</span>
              {/if}
            {/if}
          </div>
          {#if activeSpaceObj?.latestMessage}
            <p class="text-xs text-[var(--ink-muted)] mt-0.5">{activeSpaceObj.latestMessage}</p>
          {/if}
        </div>

        {#if selectedSpace}
          <div class="flex flex-wrap items-center gap-1.5">
            {#if activeSpaceObj?.state === 'paused'}
              <button class="btn !text-xs" onclick={() => toggleSpaceState('active')} disabled={actionBusy}>
                <PlayCircle class="w-3.5 h-3.5" /> Resume AI
              </button>
            {:else}
              <button class="btn !text-xs" onclick={() => toggleSpaceState('paused')} disabled={actionBusy}>
                <PauseCircle class="w-3.5 h-3.5" /> Pause AI
              </button>
            {/if}
            <button class="btn !text-xs" onclick={() => anchorSelected()} disabled={actionBusy}>
              <Anchor class="w-3.5 h-3.5" /> Anchor BSV
            </button>
            <a
              class="btn !text-xs no-underline"
              href={`/v1/spaces/${encodeURIComponent(selectedSpace)}/export?includePrivate=1`}
              download
            >
              <Archive class="w-3.5 h-3.5" /> Export .zip
            </a>
            <a
              class="btn !text-xs no-underline"
              href={`/v1/spaces/${encodeURIComponent(selectedSpace)}/markdown`}
              download={`${selectedSpace}.md`}
            >
              <Download class="w-3.5 h-3.5" /> Flat .md
            </a>
          </div>
        {/if}
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <form class="flex-1 min-w-[220px] flex gap-2" onsubmit={runSearch}>
          <div class="relative flex-1">
            <Search class="w-4 h-4 text-[var(--ink-faint)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              class="input !pl-9"
              bind:value={searchQuery}
              placeholder="Search SQLite FTS5 index (keywords, filenames, phrases)…"
            />
          </div>
          <button type="submit" class="btn">Search</button>
        </form>

        <div class="inline-flex rounded-lg border border-[var(--border-strong)] p-0.5 bg-[var(--surface-subtle)]">
          <button
            class="px-3 py-1 text-xs font-medium rounded-md cursor-pointer {viewMode === 'notes'
              ? 'bg-[var(--surface)] text-[var(--ink)] shadow-xs'
              : 'text-[var(--ink-muted)]'}"
            onclick={() => (viewMode = 'notes')}
          >
            Notes ({notes.length})
          </button>
          <button
            class="px-3 py-1 text-xs font-medium rounded-md cursor-pointer {viewMode === 'commits'
              ? 'bg-[var(--surface)] text-[var(--ink)] shadow-xs'
              : 'text-[var(--ink-muted)]'}"
            onclick={() => (viewMode = 'commits')}
          >
            Git Commits ({commits.length})
          </button>
        </div>
      </div>
    </div>

    {#if viewMode === 'notes'}
      {#if notes.length === 0}
        <div class="card p-8 text-center text-sm text-[var(--ink-muted)]">
          No notes found{searchQuery ? ` matching "${searchQuery}"` : ''}.
        </div>
      {:else}
        <div class="flex flex-col gap-3">
          {#each notes as n (`${n.shard}#${n.seq}`)}
            {@const priv = privacyLabel(n.level, n.public)}
            <article class="card p-4 flex flex-col gap-2.5">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-mono text-xs font-semibold flex items-center gap-1.5">
                    <FileCode2 class="w-3.5 h-3.5 text-[var(--accent)]" />
                    {n.path || `${n.shard}#${n.seq}`}
                  </span>
                  <span class="badge {priv.kind === 'vault' ? 'badge-vault' : priv.kind === 'ok' ? 'badge-ok' : 'badge-neutral'}">
                    {#if priv.kind === 'vault'}<Lock class="w-3 h-3" />{/if}
                    {priv.label}
                  </span>
                  {#if n.anchorTxid}
                    <span class="badge badge-ok font-mono" title={n.anchorTxid}>
                      Anchored {shortHash(n.anchorTxid, 10)}
                    </span>
                  {:else}
                    <span class="badge badge-warn">Local Draft</span>
                  {/if}
                </div>
                <div class="text-[11px] font-mono text-[var(--ink-faint)]">
                  seq #{n.seq} · {formatTime(n.createdAt)}
                </div>
              </div>
              <pre class="m-0 whitespace-pre-wrap break-words text-xs leading-relaxed bg-[var(--surface-subtle)] border border-[var(--border)] rounded-lg p-3">{n.text}</pre>
              <div class="flex flex-wrap items-center gap-3 text-[11px] font-mono text-[var(--ink-faint)]">
                <span>leaf {shortHash(n.leaf, 14)}</span>
                {#if n.commitHash}<span>commit {shortHash(n.commitHash, 12)}</span>{/if}
              </div>
            </article>
          {/each}
        </div>
      {/if}
    {:else}
      {#if commits.length === 0}
        <div class="card p-8 text-center text-sm text-[var(--ink-muted)]">
          No Git commits recorded for this Space yet.
        </div>
      {:else}
        <div class="card overflow-hidden">
          <div class="divide-y divide-[var(--border)]">
            {#each commits as c (c.commitHash)}
              <div class="p-3.5 flex flex-wrap items-start justify-between gap-3">
                <div class="flex items-start gap-2.5 min-w-0">
                  <GitCommitHorizontal class="w-4 h-4 text-[var(--accent)] mt-0.5 shrink-0" />
                  <div class="min-w-0">
                    <div class="text-sm font-medium">{c.message || '(no commit message)'}</div>
                    <div class="mt-1 flex flex-wrap items-center gap-3 text-[11px] font-mono text-[var(--ink-muted)]">
                      <span>commit {shortHash(c.commitHash, 12)}</span>
                      <span>tree {shortHash(c.treeHash, 12)}</span>
                      <span>mpe {shortHash(c.mpeRoot, 12)}</span>
                      {#if c.anchorTxid}<span class="text-[var(--ok)]">tx {shortHash(c.anchorTxid, 12)}</span>{/if}
                    </div>
                  </div>
                </div>
                <div class="text-xs text-[var(--ink-faint)] whitespace-nowrap">{formatTime(c.timestamp)}</div>
              </div>
            {/each}
          </div>
        </div>
      {/if}
    {/if}
  </section>
</div>
