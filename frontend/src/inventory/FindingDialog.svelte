<script>
  // quick look at a vulnerability of a component and its triage, one after the other without leaving the list
  import { api, json, safeUrl, ui } from '../api.svelte.js'
  import Sev from '../ui/Sev.svelte'
  import Epss from '../ui/Epss.svelte'
  import { TRIAGE } from '../ui/theme.js'
  import Remedies from './Remedies.svelte'

  // queue: the findings in the order shown when the popup was opened (a triaged one would move or leave the list)
  let { queue, start, onclose } = $props()
  let i = $state(start), a = $state(null), failed = $state(false), busy = $state(false)
  let status = $state(''), reason = $state(''), dlg = $state(), body = $state()
  let f = $derived(queue[i])
  let missing = $derived(['not_affected', 'false_positive'].includes(status) && !reason.trim())
  let dirty = $derived(status !== f.status || reason !== f.justification)

  async function go(to) {
    i = to; a = null; failed = false
    status = f.status; reason = f.justification
    body?.scrollTo(0, 0)
    const mine = f
    try {
      const r = await api(`/advisories/${mine.advisory.pk}?component=${mine.component_id}`)
      if (mine === f) a = r  // else a slower earlier answer
    } catch { if (mine === f) failed = true }
  }
  async function save(next) {
    busy = true
    try {
      if (dirty) Object.assign(f, await api(`/findings/${f.id}`, json('PUT', { status, justification: reason })))
      next && i < queue.length - 1 ? go(i + 1) : dlg.close()
    } catch { /* shown below, the popup stays open */ } finally { busy = false }
  }
  $effect(() => dlg.showModal())
  go(start)
</script>

<dialog bind:this={dlg} {onclose} aria-labelledby="finding-title">
  <header>
    <h2 id="finding-title">{f.advisory.id}</h2><Sev severity={f.advisory.severity} cvss={f.advisory.cvss} />
    {#if f.advisory.kev}<span class="badge kev">KEV</span>{/if}{#if f.advisory.eukev}<span class="badge eukev">EU KEV</span>{/if}
    {#if f.advisory.epss != null}<span class="muted">EPSS</span> <Epss value={f.advisory.epss} />{/if}
    <span class="spacer"></span>
    <button class="small" disabled={!i || busy} onclick={() => go(i - 1)} aria-label="Precedente">‹</button>
    <span class="muted">{i + 1} di {queue.length}</span>
    <button class="small" disabled={i === queue.length - 1 || busy} onclick={() => go(i + 1)} aria-label="Successiva">›</button>
    <button class="small" onclick={() => dlg.close()} aria-label="Chiudi">✕</button>
  </header>

  <div class="body" bind:this={body}>
    <p><strong>{f.advisory.title}</strong></p>
    <p class="muted">{f.component ?? ''} {f.advisory.source} · match per {f.matched_by}{#if f.advisory.cves.length} · {f.advisory.cves.slice(0, 5).join(', ')}{f.advisory.cves.length > 5 ? '…' : ''}{/if}</p>
    {#if a}
      {#if a.description && a.description !== a.title}<pre class="desc">{a.description}</pre>{/if}
      <Remedies {a} />
      <p><a href={`#/advisory/${a.pk}/${f.component_id}`}>Scheda completa</a>
        {#if safeUrl(a.url)} · <a href={safeUrl(a.url)} target="_blank" rel="noreferrer">Advisory originale</a>{/if}</p>
    {:else if failed}<p class="err">Dettagli non caricati.</p>
    {:else}<p class="muted">Caricamento…</p>{/if}
  </div>

  <form onsubmit={(e) => { e.preventDefault(); save(true) }}>
    <div class="chips cluster" role="group" aria-label="Stato">
      {#each Object.entries(TRIAGE) as [s, [label]]}<button type="button" class:on={status === s} aria-pressed={status === s} onclick={() => (status = s)}>{label}</button>{/each}
    </div>
    <input bind:value={reason} aria-label="Giustificazione" placeholder={missing ? 'Giustificazione obbligatoria: perché non è vulnerabile?' : 'Giustificazione (facoltativa)'} />
    {#if ui.error}<p class="err" role="alert">{ui.error}</p>{/if}
    <div class="row"><span class="spacer"></span>
      <button type="button" disabled={busy || missing || !dirty} onclick={() => save(false)}>Salva e chiudi</button>
      {#if i < queue.length - 1}<button class="primary" disabled={busy || missing}>{dirty ? 'Salva e prossima' : 'Prossima'}</button>{/if}
    </div>
  </form>
</dialog>

<style>
  dialog { width: min(56rem, 95vw); max-height: 92vh; padding: 0; }
  dialog[open] { display: flex; flex-direction: column; }
  header, form { padding: .8rem 1.2rem; }
  header { display: flex; align-items: center; flex-wrap: wrap; gap: .5rem; border-bottom: 1px solid var(--line); }
  header h2 { margin: 0; }
  .body { overflow-y: auto; padding: .4rem 1.2rem; flex: 1; min-height: 8rem; }
  .desc { max-height: 16rem; overflow-y: auto; }
  form { border-top: 1px solid var(--line); display: grid; gap: .6rem; }
  form .row { margin: 0; }
</style>
