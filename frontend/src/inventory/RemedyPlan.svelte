<script>
  // Remediation plan of a component: built by the backend (services/remedy.py) from the findings in status
  // "Vulnerabile"; only the remedies of each advisory that apply to THIS product. Optional guide from the local model.
  import Sev from '../ui/Sev.svelte'
  import { tr } from '../translate.svelte.js'
  import TranslationNote from '../ui/TranslationNote.svelte'
  import { api, safeUrl } from '../api.svelte.js'

  let { id, findings } = $props()
  let p = $state(null), guide = $state(null), busy = $state(false), err = $state('')
  let detail = $state(false)
  const VENDOR = ['fix', 'mitigate']  // steps with the vendor's own words, the others are ours
  const KIND = { urgent: ['Urgente', 'err'], check: ['Già corretta?', 'run'], update: ['Aggiorna', 'ok'], fix: ['Correzione', 'ok'], nofix: ['Senza patch', 'err'],
    mitigate: ['Mitigazione', 'queue'], general: ['Indicazione', ''], manual: ['Da verificare', 'queue'], pending: ['Triage', ''] }

  // reload when a finding is triaged (status saved: updated_at changes)
  const key = $derived(findings.map((f) => `${f.id}:${f.status}:${f.updated_at}`).join())
  $effect(() => { key; api(`/components/${id}/remediation`).then((r) => { p = r; guide = null }) })

  async function ask() {
    busy = true; err = ''
    try { guide = await api(`/components/${id}/remediation/ai`, { method: 'POST' }) } catch (e) { err = e.message } finally { busy = false }
  }
</script>

{#if p}
  <h2>Rimedio consigliato</h2>
  {#if !p.affected}
    <p class="muted">Nessuna vulnerabilità in stato <b>Vulnerabile</b>: il piano si compone quando, dopo aver controllato le
      advisory, ne confermi almeno una.{#if p.pending} Da valutare: {p.pending}.{/if}</p>
  {:else}
    <section class="card plan">
      <p class="muted">{p.affected} vulnerabilità confermate su <b>{p.component}</b>. Sono riportati solo i rimedi che le advisory
        indicano per questo prodotto{#if p.target}; versione di destinazione <b>{p.target.version}</b>{/if}.</p>
      {#if p.steps.some((s) => VENDOR.includes(s.kind))}<TranslationNote />{/if}
      <ol>
        {#each p.steps as s}
          <li><span class="pill {KIND[s.kind][1]}">{KIND[s.kind][0]}</span>
            <span class="txt">{VENDOR.includes(s.kind) ? tr(s.text) : s.text}</span>
            {#if s.url}<a href={safeUrl(s.url)} target="_blank" rel="noreferrer">link</a>{/if}
            {#if s.advisories.length}<div class="muted small">{s.advisories.join(', ')}</div>{/if}</li>
        {/each}
      </ol>
      <details bind:open={detail}>
        <summary>Dettaglio per advisory ({p.items.length})</summary>
        {#if detail}<table>
          <thead><tr><th>Advisory</th><th>Gravità</th><th>Corretta in</th><th>Rimedi per questo prodotto</th></tr></thead>
          <tbody>
            {#each p.items as i}
              <tr><td class="nowrap"><a href={`#/advisory/${i.pk}/${id}`}>{i.id}</a>{#if i.kev} <span class="pill err">KEV</span>{/if}</td>
                <td><Sev severity={i.severity} cvss={i.cvss} /></td>
                <td>{i.fix ? `${i.fix.inclusive ? '' : '> '}${i.fix.version}` : '—'}{#if i.installed} <span class="muted small">(installata)</span>{/if}</td>
                <td>{#each i.remedies as r}<div><b>{p.cat_label[r.cat] ?? r.cat}</b>: {tr(r.text).slice(0, 300)}{tr(r.text).length > 300 ? '…' : ''}</div>
                  {:else}<span class="muted">nessuno</span>{/each}
                  {#if i.other_products}<div class="muted small">+ {i.other_products} per altri prodotti</div>{/if}</td></tr>
            {/each}
          </tbody>
        </table>{/if}
      </details>
      {#if p.ai}
        <div class="ai">
          <button class="small" onclick={ask} disabled={busy}>{busy ? 'Il modello locale sta scrivendo…' : 'Genera guida con AI locale'}</button>
          {#if err}<span class="pill err">{err}</span>{/if}
          {#if guide}<pre>{guide.text}</pre><div class="muted small">Generata da {guide.model} sui soli dati delle advisory: verificala prima di intervenire.</div>{/if}
        </div>
      {/if}
    </section>
  {/if}
{/if}

<style>
  .plan ol { padding-left: 1.2rem; display: grid; gap: .55rem; }
  .plan li .pill { margin-right: .4rem; }
  .txt { white-space: pre-wrap; }
  .small { font-size: .8rem; }
  .ai { margin-top: .8rem; display: grid; gap: .5rem; justify-items: start; }
  .ai pre { width: 100%; }
</style>
