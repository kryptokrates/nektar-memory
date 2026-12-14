<script lang="ts">
  import { CheckCircle2, FileCheck2, Gavel, Scale, ShieldAlert, ShieldCheck, Upload } from '@lucide/svelte'
  import { api, shortHash, type AdjudicateResponse, type JudgeHealth, type VerifyResult } from '../lib/api'

  let { judgeHealth = null }: { judgeHealth?: JudgeHealth | null } = $props()

  // Offline Verifier state
  let verifyInput = $state('')
  let verifyBusy = $state(false)
  let verifyResult = $state<VerifyResult | null>(null)
  let verifyError = $state<string | null>(null)

  // Judge Bridge state
  let liveJudge = $state<JudgeHealth | null>(null)
  let syncFilePath = $state('')
  let syncShard = $state('governance')
  let syncAnchor = $state(false)
  let syncResult = $state<string | null>(null)
  let syncError = $state<string | null>(null)
  let syncBusy = $state(false)

  let adjShard = $state('governance')
  let adjQuery = $state('')
  let adjProhibition = $state('')
  let adjResult = $state<AdjudicateResponse | null>(null)
  let adjError = $state<string | null>(null)
  let adjBusy = $state(false)

  let effectiveJudge = $derived(liveJudge ?? judgeHealth)

  async function refreshJudge() {
    try {
      liveJudge = await api.judgeStatus()
    } catch {
      // ignore probe failure
    }
  }

  async function runTextVerify(e: Event) {
    e.preventDefault()
    const raw = verifyInput.trim()
    if (!raw) return
    verifyBusy = true
    verifyError = null
    verifyResult = null
    try {
      const isSingleToken = !raw.includes('\n') && (raw.startsWith('nektarr1.') || raw.startsWith('nektarp1.'))
      verifyResult = await api.verifyTokenOrMarkdown(isSingleToken ? { token: raw } : { markdown: raw })
    } catch (err) {
      verifyError = (err as Error).message
    } finally {
      verifyBusy = false
    }
  }

  async function handleArchiveUpload(e: Event) {
    const input = e.currentTarget as HTMLInputElement
    const file = input.files?.[0]
    if (!file) return
    verifyBusy = true
    verifyError = null
    verifyResult = null
    try {
      verifyResult = await api.verifyArchive(file)
    } catch (err) {
      verifyError = (err as Error).message
    } finally {
      verifyBusy = false
      input.value = ''
    }
  }

  async function runJudgeSync(e: Event) {
    e.preventDefault()
    if (!syncFilePath.trim()) return
    syncBusy = true
    syncError = null
    syncResult = null
    try {
      const res = await api.judgeSyncFacts(syncFilePath.trim(), syncShard.trim() || 'governance', syncAnchor)
      syncResult = JSON.stringify(res, null, 2)
    } catch (err) {
      syncError = (err as Error).message
    } finally {
      syncBusy = false
    }
  }

  async function runAdjudicate(e: Event) {
    e.preventDefault()
    if (!adjQuery.trim()) return
    adjBusy = true
    adjError = null
    adjResult = null
    try {
      adjResult = await api.judgeAdjudicate(adjShard.trim() || 'governance', adjQuery.trim(), adjProhibition.trim())
    } catch (err) {
      adjError = (err as Error).message
    } finally {
      adjBusy = false
    }
  }
</script>

<div class="grid grid-cols-1 xl:grid-cols-2 gap-5">
  <!-- Offline Verifier -->
  <section class="card p-5 flex flex-col gap-4">
    <div>
      <h2 class="text-sm font-semibold flex items-center gap-2">
        <ShieldCheck class="w-4 h-4 text-[var(--accent)]" />
        Offline Archive &amp; Receipt Verifier
      </h2>
      <p class="text-xs text-[var(--ink-muted)] mt-1 leading-relaxed">
        Verify any Open Memory Archive (<code class="font-mono">.zip</code>), <code class="font-mono">nektarr1.*</code> receipt token, or Markdown document containing embedded receipt callouts — 100% locally.
      </p>
    </div>

    <label class="card-subtle p-4 border-dashed border-2 border-[var(--border-strong)] flex flex-col items-center justify-center gap-1.5 cursor-pointer hover:border-[var(--accent)] transition-colors text-center">
      <Upload class="w-5 h-5 text-[var(--accent)]" />
      <span class="text-xs font-medium">Choose a `.nektar-space.zip` Open Memory Archive to verify</span>
      <span class="text-[11px] text-[var(--ink-faint)]">Validates SHA-256 content hashes, Git-DAG tree, signatures, and BSV SPV proofs</span>
      <input type="file" accept=".zip,application/zip" class="hidden" onchange={handleArchiveUpload} disabled={verifyBusy} />
    </label>

    <form class="flex flex-col gap-2.5" onsubmit={runTextVerify}>
      <label class="text-xs text-[var(--ink-muted)] flex flex-col gap-1">
        Or paste a `nektarr1.*` receipt token or Markdown text with embedded receipts:
        <textarea
          class="textarea font-mono min-h-[110px]"
          bind:value={verifyInput}
          placeholder="nektarr1....&#10;— or paste Markdown containing > [!NOTE] Nektar Verdict / receipt callouts"
        ></textarea>
      </label>
      <div class="flex justify-end">
        <button type="submit" class="btn btn-primary" disabled={verifyBusy || !verifyInput.trim()}>
          <FileCheck2 class="w-4 h-4" /> Verify Now
        </button>
      </div>
    </form>

    {#if verifyError}
      <div class="rounded-lg p-3 text-xs bg-[var(--err-bg)] text-[var(--err)]">{verifyError}</div>
    {/if}

    {#if verifyResult}
      <div class="card-subtle p-4 flex flex-col gap-2.5">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-semibold uppercase tracking-wide flex items-center gap-1.5">
            {#if verifyResult.ok}
              <CheckCircle2 class="w-4 h-4 text-[var(--ok)]" />
              <span class="text-[var(--ok)]">Verified ({verifyResult.verdict})</span>
            {:else}
              <ShieldAlert class="w-4 h-4 text-[var(--err)]" />
              <span class="text-[var(--err)]">Verification Failed ({verifyResult.verdict})</span>
            {/if}
          </span>
          <span class="badge badge-neutral">{verifyResult.kind}</span>
        </div>

        {#if verifyResult.reason}
          <p class="text-xs text-[var(--ink-muted)] m-0">{verifyResult.reason}</p>
        {/if}

        {#if verifyResult.archiveReport}
          <div class="grid grid-cols-2 gap-2 text-xs font-mono pt-1">
            <div>Space: <strong>{verifyResult.archiveReport.space || '—'}</strong></div>
            <div>Branch: <strong>{verifyResult.archiveReport.branch || 'main'}</strong></div>
            <div>Files: <strong>{verifyResult.archiveReport.fileCount ?? 0}</strong></div>
            <div>Commits: <strong>{verifyResult.archiveReport.commitCount ?? 0}</strong></div>
            <div class="col-span-2">HEAD: {shortHash(verifyResult.archiveReport.headCommit, 18)}</div>
          </div>
        {/if}

        {#if verifyResult.embeddedReceipts && verifyResult.embeddedReceipts.length > 0}
          <div class="text-xs">
            Found {verifyResult.embeddedReceipts.length} embedded receipt reference(s) in Markdown.
          </div>
        {/if}

        <div class="text-[11px] text-[var(--ink-faint)] border-t border-[var(--border)] pt-2 leading-relaxed">
          {verifyResult.truthNote}
        </div>
      </div>
    {/if}
  </section>

  <!-- Optional Nektar Robot Judge Bridge -->
  <section class="card p-5 flex flex-col gap-4">
    <div class="flex items-start justify-between gap-2">
      <div>
        <h2 class="text-sm font-semibold flex items-center gap-2">
          <Scale class="w-4 h-4 text-[var(--accent)]" />
          Nektar Robot Judge Bridge (Optional)
        </h2>
        <p class="text-xs text-[var(--ink-muted)] mt-1 leading-relaxed">
          Connects over BRC-104 authenticated HTTP to a co-located <code class="font-mono">nektar</code> Robot Judge (<code class="font-mono">:18420</code>) to promote Markdown frontmatter facts into Mangle Law Books and run formal adjudications.
        </p>
      </div>
      <button class="btn !text-xs shrink-0" onclick={refreshJudge}>Probe</button>
    </div>

    <div class="card-subtle p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs">
      <div class="flex items-center gap-2">
        {#if effectiveJudge?.connected}
          <span class="badge badge-ok">Connected</span>
          <span class="font-mono">{effectiveJudge.baseUrl}</span>
        {:else if effectiveJudge?.configured}
          <span class="badge badge-warn">Configured · Offline</span>
          <span class="font-mono">{effectiveJudge.baseUrl}</span>
        {:else}
          <span class="badge badge-neutral">Standalone Mode</span>
          <span class="text-[var(--ink-muted)]">Start with <code class="font-mono">--judge-url http://127.0.0.1:18420</code> to link</span>
        {/if}
      </div>
      {#if effectiveJudge?.version}
        <span class="font-mono text-[var(--ink-faint)]">v{effectiveJudge.version}</span>
      {/if}
    </div>

    <!-- Frontmatter fact sync -->
    <form class="flex flex-col gap-2.5 border-t border-[var(--border)] pt-3" onsubmit={runJudgeSync}>
      <h3 class="text-xs font-semibold uppercase tracking-wide text-[var(--ink-muted)]">
        1. Sync Markdown Frontmatter Facts → Law Book
      </h3>
      <div class="grid grid-cols-1 sm:grid-cols-[1fr_150px] gap-2">
        <input class="input font-mono" bind:value={syncFilePath} placeholder="Path to .md file with nektar_facts frontmatter" />
        <input class="input" bind:value={syncShard} placeholder="Target shard" />
      </div>
      <div class="flex items-center justify-between">
        <label class="inline-flex items-center gap-2 text-xs text-[var(--ink-muted)] cursor-pointer">
          <input type="checkbox" bind:checked={syncAnchor} />
          Anchor Law Book after commit
        </label>
        <button type="submit" class="btn !text-xs" disabled={syncBusy || !effectiveJudge?.configured || !syncFilePath.trim()}>
          Push Typed Atoms
        </button>
      </div>
      {#if syncError}
        <div class="rounded-lg p-2.5 text-xs bg-[var(--err-bg)] text-[var(--err)]">{syncError}</div>
      {/if}
      {#if syncResult}
        <pre class="m-0 text-[11px] font-mono bg-[var(--surface-subtle)] border border-[var(--border)] rounded-lg p-2.5 overflow-x-auto">{syncResult}</pre>
      {/if}
    </form>

    <!-- Formal adjudication -->
    <form class="flex flex-col gap-2.5 border-t border-[var(--border)] pt-3" onsubmit={runAdjudicate}>
      <h3 class="text-xs font-semibold uppercase tracking-wide text-[var(--ink-muted)]">
        2. Run Formal Adjudication Query
      </h3>
      <div class="grid grid-cols-1 sm:grid-cols-[140px_1fr] gap-2">
        <input class="input" bind:value={adjShard} placeholder="Law Book shard" />
        <input class="input font-mono" bind:value={adjQuery} placeholder='e.g. can_spend("agent-1", "eur", 4500)' />
      </div>
      <input
        class="input font-mono"
        bind:value={adjProhibition}
        placeholder='Optional prohibition query, e.g. forbid("agent-1")'
      />
      <div class="flex justify-end">
        <button type="submit" class="btn btn-primary !text-xs" disabled={adjBusy || !effectiveJudge?.configured || !adjQuery.trim()}>
          <Gavel class="w-3.5 h-3.5" /> Adjudicate
        </button>
      </div>
      {#if adjError}
        <div class="rounded-lg p-2.5 text-xs bg-[var(--err-bg)] text-[var(--err)]">{adjError}</div>
      {/if}
      {#if adjResult}
        <div class="card-subtle p-3.5 flex flex-col gap-2 text-xs">
          <div class="flex items-center justify-between">
            <span
              class="badge {adjResult.verdict === 'PROVEN'
                ? 'badge-ok'
                : adjResult.verdict === 'DENIED'
                  ? 'badge-err'
                  : 'badge-warn'}"
            >
              {adjResult.verdict}
            </span>
            {#if adjResult.receiptToken}
              <span class="font-mono text-[11px] text-[var(--ink-faint)]">{shortHash(adjResult.receiptToken, 24)}</span>
            {/if}
          </div>
          {#if adjResult.reason}
            <p class="m-0 text-[var(--ink-muted)]">{adjResult.reason}</p>
          {/if}
          {#if adjResult.truthNote}
            <p class="m-0 text-[11px] text-[var(--ink-faint)]">{adjResult.truthNote}</p>
          {/if}
        </div>
      {/if}
    </form>
  </section>
</div>
