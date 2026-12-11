<script>
  // automatic CPE search and assignment for the components of one SBOM revision that have none
  import { api, json } from './api.svelte.js'

  let { rid } = $props()
  let release = $state(null)
  let withPurl = $state(true) // NVD also covers libraries that OSV knows by purl (curl, openssl, zlib…)
  let useNvd = $state(false)
  let running = $state(false)
  let stop = false
  let results = $state({}) // component id -> outcome from /cpe-auto

  async function load() { release = await api(`/releases/${rid}`) }
  load()

  let todo = $derived((release?.components ?? []).filter((c) => !c.cpe && (withPurl || !c.purl)))
  let done = $derived(Object.keys(results).length)
  let tally = $derived(Object.values(results).reduce((a, r) => ((a[r.status] = (a[r.status] ?? 0) + 1), a), {}))

  async function start() {
    running = true; stop = false; results = {}
    try {
      for (const c of todo) {
        if (stop) break
        try { results[c.id] = await api(`/components/${c.id}/cpe-auto?nvd=${useNvd}`, { method: 'POST' }) }
        catch (e) { results[c.id] = { status: 'error', candidates: [], message: e.message } }
      }
    } finally { running = false }
  }

  async function choose(c, cand) {
    const r = await api(`/components/${c.id}`, json('PUT', { cpe: cand.cpe_full, cpe_source: cand.source }))
    results[c.id] = { ...results[c.id], status: 'chosen', cpe: r.cpe, new_findings: r.new_findings }
  }

  const LABEL = { assigned: 'assegnata', chosen: 'scelta a mano', ambiguous: 'da scegliere', none: 'nessun candidato', skipped: 'già presente', error: 'errore' }
  const SRC = { csaf: 'advisory produttore (codice d\'ordine)', nvd: 'NVD' }
</script>

{#if release}
  <div class="crumbs"><a href="#/products">Oggetti</a> › <a href={`#/product/${release.product.id}/${release.id}`}>{release.product.name}</a> › rev. {release.version}</div>
  <div class="page-head"><h1>Assegnazione automatica CPE</h1></div>
  <p class="muted">Per ogni componente senza CPE cerca, in ordine: il codice d'ordine negli advisory dei produttori (CSAF, HMS),
    nome e produttore tra le CPE delle configurazioni vulnerabili NVD nel mirror locale e, se richiesto, il dizionario CPE
    online di NVD. Assegna la CPE solo se il candidato è univoco (somiglianza ≥ 92%); negli altri casi propone i candidati.
    Ogni componente a cui viene assegnata una CPE è subito riscansionato.</p>

  <section class="card">
    <div class="row">
      <label><input type="checkbox" bind:checked={withPurl} disabled={running} /> includi i componenti con PURL</label>
      <label title="Più lento: rispetta i limiti di richieste di NVD (con chiave API ~50 ogni 30 s)"><input type="checkbox" bind:checked={useNvd} disabled={running} />
        cerca anche nel dizionario CPE online di NVD per i casi non risolti</label>
    </div>
    <div class="row">
      {#if running}
        <button onclick={() => (stop = true)}>Interrompi</button>
        <span>{done} / {todo.length}…</span>
        <progress max={todo.length} value={done}></progress>
      {:else}
        <button class="primary" onclick={start} disabled={!todo.length}>Cerca e assegna ({todo.length} componenti senza CPE)</button>
      {/if}
      {#if done}
        <span class="muted">{Object.entries(tally).map(([k, n]) => `${n} ${LABEL[k]}`).join(' · ')}</span>
      {/if}
    </div>
  </section>

  {#if done}
    <div class="table-wrap">
    <table>
      <thead><tr><th>Componente</th><th>Codice ordine</th><th>Esito</th><th>CPE</th><th class="num">Nuove vuln.</th></tr></thead>
      <tbody>
      {#each todo.filter((c) => results[c.id]) as c (c.id)}
        {@const r = results[c.id]}
        <tr>
          <td><a href={`#/component/${c.id}`}><b>{c.name}</b></a> {c.version}<div class="muted">{c.vendor}</div></td>
          <td>{c.model}</td>
          <td><span class="pill" class:ok={['assigned', 'chosen'].includes(r.status)} class:queue={r.status === 'ambiguous'}
            class:err={r.status === 'error'}>{LABEL[r.status]}</span></td>
          <td>
            {#if r.cpe}<code>{r.cpe}</code>{#if r.cpe_source}<div class="muted">{r.cpe_source}{r.score != null ? ` · ${Math.round(r.score * 100)}%` : ''}</div>{/if}{/if}
            {#if r.status === 'ambiguous'}
              <ul class="cands">
                {#each r.candidates.filter((x) => x.cpe) as x}
                  <li><button class="link" onclick={() => choose(c, x)}>{x.cpe_full}</button>
                    <span class="muted">{Math.round(x.score * 100)}% · {SRC[x.source] ?? x.source} · {x.info}</span></li>
                {/each}
              </ul>
            {:else if r.status === 'none' || r.status === 'error'}
              <span class="muted">{r.message ?? 'inseriscila a mano dalla pagina del componente'}</span>
            {/if}
          </td>
          <td class="num">{r.new_findings || ''}</td>
        </tr>
      {/each}
      </tbody>
    </table>
    </div>
  {/if}
{/if}

<style>
  .cands { margin: .2rem 0 0; padding-left: 1rem; }
  code { font-size: .8rem; }
  progress { width: 12rem; }
</style>
