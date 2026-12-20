<script>
  import Sev from './ui/Sev.svelte'
  import Epss from './ui/Epss.svelte'
  import { TRIAGE } from './ui/theme.js'
  import { api, when, safeUrl, euvdUrl } from './api.svelte.js'

  let { pk, from = '' } = $props()  // from: component the user came from
  let a = $state(null)

  ;(async () => { a = await api(`/advisories/${pk}${from ? `?component=${from}` : ''}`) })()
  const fc = $derived(a?.for_component)
  const CAT = { vendor_fix: 'Correzione del produttore', mitigation: 'Mitigazione', workaround: 'Soluzione temporanea',
    none_available: 'Nessuna correzione disponibile', no_fix_planned: 'Nessuna correzione prevista', '': 'Rimedio' }
  const range = (c) => [c.si && `≥ ${c.si}`, c.se && `> ${c.se}`, c.ei && `≤ ${c.ei}`, c.ee && `< ${c.ee}`].filter(Boolean).join(', ')
</script>

{#if a}
  <div class="crumbs"><a href="#/advisories">Vulnerabilità</a> › {a.id}</div>
  <div class="page-head"><h1>{a.id} <Sev severity={a.severity} cvss={a.cvss} /></h1>
    {#if from}<span class="spacer"></span>
      <a class="button small" href={`#/component/${from}`}>← Torna a {a.findings.find((f) => f.component_id === +from)?.component ?? 'componente'}</a>{/if}</div>
  <p><strong>{a.title}</strong></p>

  <section class="card">
    <dl>
      <dt>Fonte</dt><dd>{#if a.group_id}<a href={`#/source/${a.group_id}`}>{a.group}</a> › {/if}<a href={`#/source/${a.source_id}`}>{a.source}</a>
        <span class="muted">({a.source_type.toUpperCase()} · {a.category})</span></dd>
      <dt>Link</dt><dd>{#if a.url}<a href={safeUrl(a.url)} target="_blank" rel="noreferrer">{a.url}</a>{/if}</dd>
      {#if a.cves.length}<dt>CVE</dt><dd>{a.cves.join(', ')}</dd>{/if}
      {#if a.cwes.length}<dt>CWE</dt><dd>{#each a.cwes as c, i}{i ? ', ' : ''}<a href={`https://cwe.mitre.org/data/definitions/${c.slice(4)}.html`} target="_blank" rel="noreferrer">{c}</a>{/each}</dd>{/if}
      {#if a.vector}<dt>Vettore</dt><dd><code>{a.vector}</code></dd>{/if}
      <dt>Pubblicato</dt><dd>{when(a.published)}</dd>
      <dt>Modificato</dt><dd>{when(a.modified)}</dd>
    </dl>
  </section>

  {#if a.description && a.description !== a.title}<h2>Descrizione</h2><pre>{a.description}</pre>{/if}
  {#snippet remedies(list)}
    {#each list as r}<div class="rem"><b>{CAT[r.cat] ?? r.cat}</b>{#if r.cves?.length} <span class="muted">({r.cves.join(', ')})</span>{/if}
      {#if r.text}<pre>{r.text}</pre>{/if}{#if r.url}<a href={safeUrl(r.url)} target="_blank" rel="noreferrer">{r.url}</a>{/if}</div>{/each}
  {/snippet}
  {#if fc}
    <h2>Rimedio per {fc.component}</h2>
    <section class="card mine">
      {#if fc.fix}<p>Versione senza la vulnerabilità: <b>{fc.fix.inclusive ? '' : 'successiva a '}{fc.fix.version}</b>{fc.fix.inclusive ? ' o successiva' : ''}.</p>{/if}
      {#if fc.remedies.some((r) => !r.general)}{@render remedies(fc.remedies.filter((r) => !r.general))}
      {:else if !fc.fix}<p class="muted">L'advisory non indica un rimedio specifico per questo prodotto.</p>{/if}
      {#if fc.remedies.some((r) => r.general)}<details><summary>Testo completo dell'advisory, non filtrato per prodotto:
        cerca la riga del modello</summary><pre>{a.remediation}</pre></details>{/if}
    </section>
    {#if fc.others.length}<details class="card"><summary>Rimedi per altri prodotti dell'advisory ({fc.others.length})</summary>
      {@render remedies(fc.others)}</details>{/if}
  {:else if a.remediations?.length}<h2>Rimedi indicati dal produttore</h2>{@render remedies(a.remediations)}
  {:else if a.remediation}<h2>Rimedio indicato dal produttore</h2><pre>{a.remediation}</pre>{/if}

  {#if a.kev || a.eukev || a.epss != null || a.euvd_ids.length}
    <!-- closed by default; the summary keeps the badges visible -->
    <details class="card" style={a.kev || a.eukev ? 'border-left:3px solid var(--xpl)' : ''}>
      <summary>Priorità di sfruttamento
        {#if a.kev}<span class="badge kev">KEV</span>{/if}
        {#if a.eukev}<span class="badge eukev">EU KEV</span>{/if}
        {#if a.epss != null}<Epss value={a.epss} />{/if}</summary>
      <dl>
        {#each a.cve_info as i (i.cve)}
          <dt>{i.cve}</dt>
          <dd>
            {#if i.kev_added}<span class="badge kev">KEV</span> sfruttata attivamente, in catalogo CISA dal {i.kev_added}, scadenza {i.kev_due}
              {#if i.kev_ransomware}<span class="badge epss-hi">usata in ransomware</span>{/if}
              {#if i.kev_action}<div class="muted">{i.kev_action}</div>{/if}
            {/if}
            {#if i.euvd_sources.includes('eukev')}<div><span class="badge eukev">EU KEV</span> sfruttata attivamente secondo ENISA, in elenco dal {i.euvd_added}</div>
            {:else if i.euvd_added}<div class="muted">nel dump KEV di ENISA dal {i.euvd_added} (da CISA KEV)</div>{/if}
            {#if i.euvd_id}<div class="muted">EUVD: <a href={euvdUrl(i.euvd_id)} target="_blank" rel="noreferrer">{i.euvd_id}</a></div>{/if}
            {#if i.epss != null}<div>EPSS <Epss value={i.epss} />
              <span class="muted">probabilità di sfruttamento nei prossimi 30 giorni · percentile {Math.round(i.epss_pct * 100)}</span></div>{/if}
          </dd>
        {/each}
      </dl>
    </details>
  {/if}

  {#if a.related.length}
    <h2>Stessa vulnerabilità in altre fonti</h2>
    <ul>{#each a.related as r (r.pk)}<li><a href={`#/advisory/${r.pk}${from && `/${from}`}`}>{r.id}</a> <Sev severity={r.severity} cvss={r.cvss} /> <span class="muted">{r.source}</span></li>{/each}</ul>
  {/if}

  <h2>Componenti dell'inventario colpiti ({a.findings.length})</h2>
  {#if a.findings.length}
    <table>
      <thead><tr><th>Oggetto / revisione</th><th>Componente</th><th>Match</th><th>Stato</th><th>Giustificazione</th></tr></thead>
      <tbody>{#each a.findings as f (f.id)}
        <tr><td><a href={`#/product/${f.product_id}/${f.release_id}`}>{f.release}</a></td><td><a href={`#/component/${f.component_id}`}>{f.component}</a></td><td>{f.matched_by}</td><td><span class="pill {TRIAGE[f.status][1]}">{TRIAGE[f.status][0]}</span></td><td>{f.justification}</td></tr>
      {/each}</tbody>
    </table>
  {:else}<p class="muted">Nessun componente colpito nelle release scansionate.</p>{/if}

  {#if a.cpe_matches.length}
    <h2>Configurazioni vulnerabili (CPE)</h2>
    <table>
      <thead><tr><th>CPE</th><th>Versione</th><th>Intervallo</th></tr></thead>
      <tbody>{#each a.cpe_matches as c (c.id)}<tr><td><code>{c.base}</code></td><td>{c.version}</td><td>{range(c)}</td></tr>{/each}</tbody>
    </table>
  {/if}

  {#if a.packages.length}
    <h2>Pacchetti colpiti</h2>
    <table>
      <thead><tr><th>Pacchetto</th><th>Intervalli (introdotto → corretto / ultimo colpito)</th><th>Versioni elencate</th></tr></thead>
      <tbody>{#each a.packages as p (p.id)}
        <tr><td><code>{p.key}</code></td>
          <td>{#each p.ranges as [i, fx, last]}<div>{i} → {fx || (last ? `≤ ${last}` : '…')}</div>{/each}</td>
          <td class="muted">{p.versions.join(', ')}{p.n_versions > p.versions.length ? ` … (${p.n_versions})` : ''}</td></tr>
      {/each}</tbody>
    </table>
  {/if}

  {#if a.products.length}
    <h2>Prodotti indicati nell'advisory CSAF</h2>
    <table>
      <thead><tr><th>Codice d'ordine</th><th>CPE</th><th>Nome (normalizzato)</th></tr></thead>
      <tbody>{#each a.products.slice(0, 300) as p}<tr><td>{p.m}</td><td><code>{p.c}</code></td><td class="muted">{p.n}</td></tr>{/each}</tbody>
    </table>
  {/if}

  {#if a.references.length}
    <h2>Riferimenti</h2>
    <ul>{#each a.references as r}<li><a href={safeUrl(r)} target="_blank" rel="noreferrer">{r}</a></li>{/each}</ul>
  {/if}
{/if}

<style>
  .mine { border-left: 3px solid var(--ok); }
  .rem { margin: .4rem 0 .8rem; }
</style>
