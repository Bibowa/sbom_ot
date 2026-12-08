<script>
  import { api, when, num, SEVERITIES, sevClass, epssText, epssClass, ENRICH_TYPES } from './api.svelte.js'

  const EMPTY = { q: '', scope: 'id_title', category: '', source_id: '', type: '', severity: [], kev: false, eukev: false,
    epss_min: '', cvss_min: '', cvss_max: '', published_from: '', published_to: '', cwe: '', vector: '',
    with_findings: false, sort: 'modified', dir: 'desc', size: 50 }
  // ready-made searches; the user's own are kept in this browser (localStorage)
  const PRESETS = [
    { name: 'Sfruttate attivamente (KEV)', f: { kev: true, sort: 'published' } },
    { name: 'Sfruttate secondo ENISA (EU KEV)', f: { eukev: true, sort: 'published' } },
    { name: 'Nei miei prodotti', f: { with_findings: true, sort: 'severity' } },
    { name: 'Critiche e alte, ultimi 30 giorni', f: { severity: ['CRITICAL', 'HIGH'], published_from: daysAgo(30), sort: 'published' } },
    { name: 'Da rete senza autenticazione', f: { vector: 'AV:N PR:N UI:N', cvss_min: '7', sort: 'cvss' } },
    { name: 'Probabile sfruttamento (EPSS ≥ 10%)', f: { epss_min: '0.1', sort: 'epss' } },
    { name: 'Advisory dei produttori OT', f: { category: 'Produttore', sort: 'published' } },
  ]
  const EPSS_STEPS = [['', 'qualsiasi'], ['0.01', '≥ 1%'], ['0.05', '≥ 5%'], ['0.1', '≥ 10%'], ['0.5', '≥ 50%']]
  const COLS = [['id', 'ID'], ['severity', 'Severità'], ['cvss', 'CVSS', 'num'], ['epss', 'EPSS', 'num'], ['title', 'Titolo'],
    ['source', 'Fonte'], ['published', 'Pubblicato'], ['modified', 'Modificato'], [null, 'Finding', 'num']]

  function daysAgo(n) { return new Date(Date.now() - n * 864e5).toISOString().slice(0, 10) }
  const clone = (x) => JSON.parse(JSON.stringify(x))

  // "Vedi tutti gli advisory" on a source page preselects that source (a group member is not in the select: added)
  const pre = JSON.parse(sessionStorage.advSource ?? 'null')
  delete sessionStorage.advSource
  // the filters survive opening an advisory and coming back (same tab)
  let f = $state({ ...clone(EMPTY), ...JSON.parse(sessionStorage.advFilters ?? '{}'), ...(pre ? { source_id: pre.id } : {}) })
  if (!Array.isArray(f.severity)) f.severity = f.severity ? [f.severity] : []
  let page = $state(1)
  let data = $state({ total: 0, items: [] })
  let summary = $state({ categories: {}, severities: {} })
  let sources = $state([])
  let saved = $state(JSON.parse(localStorage.advSearches ?? '[]'))
  let more = $state(false)
  let loading = $state(false)
  let timer, seq = 0

  // only what differs from the defaults: query string, "active filters" chips, saved searches
  const blank = (v) => v === '' || v == null || v === false || (Array.isArray(v) && !v.length)
  const changed = (x) => Object.fromEntries(Object.entries(x).filter(([k, v]) =>
    !(blank(v) && blank(EMPTY[k])) && JSON.stringify(v) !== JSON.stringify(EMPTY[k])))
  let active = $derived(changed(f))
  let advancedOn = $derived(['epss_min', 'cvss_min', 'cvss_max', 'published_from', 'published_to', 'cwe', 'vector', 'type']
    .filter((k) => k in active).length)

  async function load() {
    sessionStorage.advFilters = JSON.stringify(f)
    const p = new URLSearchParams({ page, size: f.size, sort: f.sort, dir: f.dir })
    for (const [k, v] of Object.entries(changed(f))) {
      if (['size', 'sort', 'dir'].includes(k)) continue
      p.set(k, Array.isArray(v) ? v.join(',') : v)
    }
    const mine = ++seq
    loading = true
    try {
      const d = await api(`/advisories?${p}`)
      if (mine === seq) data = d  // a slower earlier answer must not overwrite a newer one
    } finally {
      if (mine === seq) loading = false
    }
  }
  const reload = () => { page = 1; load() }
  const later = () => { clearTimeout(timer); timer = setTimeout(reload, 350) }
  const toggle = (k, v) => { f[k] = f[k] === v ? '' : v; reload() }
  const toggleSev = (s) => { f.severity = f.severity.includes(s) ? f.severity.filter((x) => x !== s) : [...f.severity, s]; reload() }
  const flag = (k) => { f[k] = !f[k]; reload() }
  function sortBy(k) {
    if (!k) return
    if (f.sort === k) f.dir = f.dir === 'desc' ? 'asc' : 'desc'
    else { f.sort = k; f.dir = ['id', 'title', 'source'].includes(k) ? 'asc' : 'desc' }
    reload()
  }
  function apply(x) { f = { ...clone(EMPTY), ...clone(x) }; more = advancedOn > 0; reload() }
  function clearOne(k) { f[k] = clone(EMPTY[k]); reload() }

  function saveSearch() {
    const name = prompt('Nome della ricerca', '')?.trim()
    if (!name) return
    saved = [...saved.filter((s) => s.name !== name), { name, f: changed(f) }]
    localStorage.advSearches = JSON.stringify(saved)
  }
  function dropSearch(name) {
    saved = saved.filter((s) => s.name !== name)
    localStorage.advSearches = JSON.stringify(saved)
  }

  // labels of the active-filter chips
  const srcName = (id) => sources.find((s) => String(s.id) === String(id))?.name ?? id
  const LABEL = {
    q: (v) => `“${v}”` + (f.scope === 'all' ? ' (anche descrizione)' : ''), category: (v) => `categoria: ${v}`,
    source_id: (v) => `fonte: ${srcName(v)}`, type: (v) => `tipo: ${v.toUpperCase()}`, severity: (v) => v.join(' + '),
    kev: () => 'sfruttate (KEV)', eukev: () => 'EU KEV', epss_min: (v) => `EPSS ≥ ${epssText(+v)}`, cvss_min: (v) => `CVSS ≥ ${v}`, cvss_max: (v) => `CVSS ≤ ${v}`,
    published_from: (v) => `dal ${v}`, published_to: (v) => `al ${v}`, cwe: (v) => `CWE-${String(v).replace(/\D/g, '')}`,
    vector: (v) => `vettore ${v.toUpperCase()}`, with_findings: () => 'con finding',
  }
  let chips = $derived(Object.keys(active).filter((k) => LABEL[k]).map((k) => [k, LABEL[k](f[k])]))
  let pages = $derived(Math.max(1, Math.ceil(data.total / f.size)))
  let first = $derived(data.total ? (page - 1) * f.size + 1 : 0)

  ;(async () => {
    summary = await api('/advisories/summary')
    sources = (await api('/sources')).filter((s) => !ENRICH_TYPES.includes(s.type))
    if (pre && !sources.some((s) => s.id === pre.id)) sources = [...sources, pre]
    more = advancedOn > 0
    load()
  })()
</script>

<h1>Vulnerabilità</h1>
<p class="muted">Advisory copiati nel database dalle fonti (pagina Fonti). Totale nel mirror:
  {num(Object.values(summary.categories).reduce((a, b) => a + b, 0))}</p>

<div class="row chips">
  <strong>Ricerche</strong>
  {#each PRESETS as p}<button onclick={() => apply(p.f)}>{p.name}</button>{/each}
  {#each saved as s (s.name)}
    <span class="saved"><button class="mine" onclick={() => apply(s.f)} title="Ricerca salvata">★ {s.name}</button><button
      class="x" onclick={() => dropSearch(s.name)} title="Elimina ricerca salvata" aria-label={`Elimina ${s.name}`}>×</button></span>
  {/each}
</div>

<div class="card filters">
  <div class="row">
    <input placeholder="Cerca: ID, titolo, prodotto (CVE-2024-…, SSA-…, openssl…). Più parole = tutte" class="wide"
      bind:value={f.q} oninput={later} aria-label="Cerca" />
    <label class="muted"><input type="checkbox" checked={f.scope === 'all'}
      onchange={(e) => { f.scope = e.target.checked ? 'all' : 'id_title'; if (f.q) reload() }} /> anche descrizione e CVE collegate</label>
    <select bind:value={f.source_id} onchange={reload} aria-label="Fonte">
      <option value="">Tutte le fonti</option>
      {#each sources as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
    </select>
  </div>
  <div class="row chips">
    <strong>Severità</strong>
    {#each SEVERITIES as s}
      <button class:on={f.severity.includes(s)} onclick={() => toggleSev(s)}>{s} · {num(summary.severities[s] ?? 0)}</button>
    {/each}
  </div>
  <div class="row chips">
    <strong>Categoria</strong>
    {#each Object.entries(summary.categories) as [c, n]}
      <button class:on={f.category === c} onclick={() => toggle('category', c)}>{c} · {num(n)}</button>
    {/each}
  </div>
  <div class="row chips">
    <strong>Priorità</strong>
    <button class:on={f.kev} onclick={() => flag('kev')} title="Sfruttate attivamente: catalogo CISA KEV o dump KEV di ENISA">Solo KEV</button>
    <button class:on={f.eukev} onclick={() => flag('eukev')} title="Nell'elenco EU KEV di ENISA (vulnerabilità sfruttate, vista europea)">Solo EU KEV</button>
    <button class:on={f.with_findings} onclick={() => flag('with_findings')} title="Advisory che hanno almeno un finding nei prodotti">Con finding nei prodotti</button>
    <button class="link" onclick={() => (more = !more)}>{more ? '▾' : '▸'} Filtri avanzati{advancedOn ? ` (${advancedOn})` : ''}</button>
  </div>
  {#if more}
    <div class="adv">
      <label>CVSS da <input type="number" min="0" max="10" step="0.1" class="narrow" bind:value={f.cvss_min} oninput={later} />
        a <input type="number" min="0" max="10" step="0.1" class="narrow" bind:value={f.cvss_max} oninput={later} /></label>
      <label>EPSS <select bind:value={f.epss_min} onchange={reload}>
        {#each EPSS_STEPS as [v, t]}<option value={v}>{t}</option>{/each}</select></label>
      <label>Pubblicato dal <input type="date" bind:value={f.published_from} onchange={reload} />
        al <input type="date" bind:value={f.published_to} onchange={reload} /></label>
      <label>CWE <input placeholder="es. 79" class="narrow" bind:value={f.cwe} oninput={later} /></label>
      <label title="Parti del vettore CVSS che devono esserci tutte, es. AV:N PR:N (rete, senza privilegi)">Vettore
        <input placeholder="AV:N PR:N" bind:value={f.vector} oninput={later} style="width:9rem" /></label>
      <label>Tipo <select bind:value={f.type} onchange={reload}>
        <option value="">tutti</option><option value="nvd">NVD</option><option value="csaf">CSAF</option>
        <option value="hms">HMS (PDF)</option><option value="osv">OSV</option></select></label>
    </div>
  {/if}
</div>

<div class="row">
  {#if chips.length}
    <span class="muted">Filtri attivi:</span>
    {#each chips as [k, t] (k)}<span class="pill">{t}<button class="x" onclick={() => clearOne(k)} aria-label={`Rimuovi ${t}`}>×</button></span>{/each}
    <button class="small" onclick={() => apply({})}>Azzera</button>
    <button class="small" onclick={saveSearch} title="Salva questi filtri tra le ricerche (in questo browser)">★ Salva ricerca</button>
  {/if}
  <span class="spacer"></span>
  <span class="muted">{loading ? 'caricamento…' : `${num(first)}–${num(Math.min(page * f.size, data.total))} di ${num(data.total)}`}</span>
  <select bind:value={f.size} onchange={reload} aria-label="Righe per pagina">
    {#each [25, 50, 100, 200] as n}<option value={n}>{n} per pagina</option>{/each}
  </select>
</div>

<div class="table-wrap" class:dim={loading}>
<table>
  <thead><tr>
    {#each COLS as [k, t, cls]}
      <th class={cls} class:sortable={k} aria-sort={f.sort === k ? (f.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
        {#if k}<button class="sort" onclick={() => sortBy(k)} title="Ordina">{t}{f.sort === k ? (f.dir === 'asc' ? ' ▲' : ' ▼') : ''}</button>{:else}{t}{/if}
      </th>
    {/each}
  </tr></thead>
  <tbody>
  {#each data.items as a (a.pk)}
    <tr>
      <td class="nowrap"><a href={`#/advisory/${a.pk}`}>{a.id}</a>
        {#if a.kev}<span class="badge kev" title={`CISA KEV · scadenza ${a.kev_due}`}>KEV</span>{/if}
        {#if a.eukev}<span class="badge eukev" title={`EU KEV di ENISA · dal ${a.eukev_added}`}>EU KEV</span>{/if}
        {#if a.cves.length && a.cves[0] !== a.id}<div class="muted">{a.cves.slice(0, 3).join(', ')}{a.cves.length > 3 ? '…' : ''}</div>{/if}</td>
      <td><span class="badge {sevClass(a.severity)}">{a.severity || 'N.D.'}</span></td>
      <td class="num">{a.cvss ?? ''}</td>
      <td class="num">{#if a.epss != null}<span class="badge {epssClass(a.epss)}" title={`percentile ${Math.round(a.epss_pct * 100)}`}>{epssText(a.epss)}</span>{/if}</td>
      <td><div class="clip" title={a.title}>{a.title}</div></td>
      <td><a href={`#/source/${a.source_id}`}>{a.source}</a><div class="muted">{a.group || a.category}</div></td>
      <td class="nowrap">{when(a.published).slice(0, 10)}</td>
      <td class="nowrap">{when(a.modified).slice(0, 10)}</td>
      <td class="num">{a.findings || ''}</td>
    </tr>
  {:else}
    <tr><td colspan="9" class="muted">{loading ? 'Caricamento…' : 'Nessun advisory con questi filtri.'}</td></tr>
  {/each}
  </tbody>
</table>
</div>
<div class="row">
  <button disabled={page <= 1} onclick={() => { page = 1; load() }} aria-label="Prima pagina">«</button>
  <button disabled={page <= 1} onclick={() => { page--; load() }} aria-label="Pagina precedente">←</button>
  <span>Pagina {num(page)} di {num(pages)}</span>
  <button disabled={page >= pages} onclick={() => { page++; load() }} aria-label="Pagina successiva">→</button>
  <button disabled={page >= pages} onclick={() => { page = pages; load() }} aria-label="Ultima pagina">»</button>
</div>

<style>
  .filters { padding-bottom: .4rem; }
  .filters .row { margin: .35rem 0; }
  .adv { display: flex; flex-wrap: wrap; gap: .6rem 1.4rem; padding: .5rem 0 .3rem; border-top: 1px dashed var(--line); margin-top: .4rem; }
  .adv label { display: flex; align-items: center; gap: .35rem; font-size: .9rem; }
  .saved { display: inline-flex; }
  .saved .mine { border-radius: 14px 0 0 14px; border-right: 0; }
  .saved .x { border-radius: 0 14px 14px 0; padding: .15rem .45rem; }
  .pill .x { background: none; border: 0; cursor: pointer; padding: 0 0 0 .2rem; color: inherit; font-size: .95rem; line-height: 1; }
  th .sort { background: none; border: 0; padding: 0; font: inherit; color: inherit; text-transform: inherit; letter-spacing: inherit; cursor: pointer; }
  th .sort:hover { color: var(--accent); background: none; }
  .dim { opacity: .6; transition: opacity .15s; }
</style>
