<script>
  // one notification: what it says, device by device, and (draft) the ways to close it
  import { api, can, json, when } from '../api.svelte.js'
  import Sev from '../ui/Sev.svelte'
  import { contractPill } from './customers.js'
  let { n, smtp = false, templates = [], showCustomer = false, onchange } = $props()
  let busy = $state(false)
  const STATUS = { draft: ['queue', 'da inviare'], sent: ['ok', 'inviata'], discarded: ['', 'scartata'] }
  let isDraft = $derived(n.status === 'draft')

  async function setTemplate(template) {
    try { await api(`/notifications/${n.id}`, json('PUT', { template })) } finally { onchange() }
  }
  async function close(action, question) {
    if (!confirm(question)) return
    busy = true
    try { await api(`/notifications/${n.id}/${action}`, { method: 'POST' }) } finally { busy = false; onchange() }
  }
</script>

<article class="card">
  <div class="row head">
    <span class="pill {STATUS[n.status][0]}">{STATUS[n.status][1]}</span>
    {#if showCustomer}<a href={`#/customer/${n.customer_id}`}><b>{n.customer}</b></a>{/if}
    {#if isDraft && !['attivo', 'in scadenza'].includes(n.contract_state)}<span class="pill err">contratto: {contractPill(n)[1]}</span>{/if}
    <span class="muted">{isDraft ? `in preparazione dal ${when(n.created_at)}` : `${when(n.closed_at)} · ${n.closed_by}`}</span>
  </div>
  {#if n.count}
    <p><b>{n.subject}</b><br /><span class="muted">A: {n.to.join(', ') || 'nessun indirizzo email'}</span></p>
    <ul class="devs">
      {#each n.devices as d}
        <li><b>{d.vendor} {d.name}</b> <span class="muted">{[d.version, d.tag, d.object].filter(Boolean).join(' · ')}</span>
          <div class="cluster">{#each d.vulns as v}
            <span class="v"><Sev severity={v.severity} /> <a href={`#/advisory/${v.pk}`} title={v.title}>{v.id}</a>{#if v.kev}&nbsp;<span class="badge kev">KEV</span>{/if}
              {#if !v.confirmed}<span class="muted">da valutare</span>{/if}</span>
          {/each}</div></li>
      {/each}
    </ul>
    {#if isDraft && can('pso')}
      <label class="row">Modello <select value={n.template} onchange={(e) => setTemplate(e.target.value)}>
        {#each templates as t}<option value={t.key} title={t.hint}>{t.label}</option>{/each}</select></label>
    {/if}
    <details><summary class="muted">Testo dell'email</summary><pre>{n.body}</pre></details>
  {:else}<p class="muted">Nessuna vulnerabilità da comunicare.</p>{/if}
  {#if isDraft && n.hidden}<p class="muted">{n.hidden} escluse: già gestite nel triage, sotto la severità scelta o di dispositivi non notificati.</p>{/if}

  {#if isDraft && can('pso')}
    <div class="row">
      {#if n.count && n.to.length}
        {#if smtp}<button class="primary" disabled={busy} onclick={() => close('send', `Inviare l'email a ${n.to.join(', ')}?`)}>{busy ? 'Invio…' : 'Invia al cliente'}</button>{/if}
        <a class="button" href={`/api/notifications/${n.id}/eml`} download title="Si apre in Outlook, pronta da inviare">Scarica email (.eml)</a>
        <button disabled={busy} onclick={() => close('send?manual=true', 'Segnare come inviata? Non verrà spedita nessuna email da qui.')}>Segna come inviata</button>
      {/if}
      <span class="spacer"></span>
      <button class="link danger" disabled={busy} onclick={() => close('discard', 'Scartare la notifica? Queste vulnerabilità non verranno riproposte per il cliente.')}>Scarta</button>
    </div>
  {:else if isDraft}<p class="muted">Può inviarla solo il PSO.</p>{/if}
</article>

<style>
  .head { margin-top: 0; }
  .devs { list-style: none; padding: 0; margin: .6rem 0; display: flex; flex-direction: column; gap: .7rem; }
  .v { white-space: nowrap; margin-right: .6rem; }
</style>
