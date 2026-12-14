<script>
  // portfolio overview as on Dependency-Track: headline numbers, open vulnerabilities by severity,
  // objects ranked by inherited risk, source health. Computed from the latest SBOM revision of each object.
  import { api, ago, num, riskScore, OPEN } from './api.svelte.js'
  import { SEV_ORDER, SEV_COLOR, SEV_LABEL, sevKey } from './ui/theme.js'
  import SeverityCounts from './inventory/SeverityCounts.svelte'
  import VulnChart from './inventory/VulnChart.svelte'
  import SevBars from './inventory/SevBars.svelte'

  let products = $state(null)
  let sources = $state([])

  api('/products').then((p) => (products = p))
  api('/sources').then((s) => (sources = s))

  // vulnerability charts: findings of the latest revision of every object, narrowed by the filters
  let findings = $state(null)
  api('/portfolio/findings').then((f) => (findings = f))
  const NO_FILTER = { kind: '', product: '', ctype: '', sev: [], kev: false }
  let flt = $state({ ...NO_FILTER })
  let filtered = $derived((findings ?? []).filter((f) =>
    (!flt.kind || f.kind === flt.kind) && (!flt.product || f.product_id === +flt.product) &&
    (!flt.ctype || f.component_type === flt.ctype) && (!flt.sev.length || flt.sev.includes(sevKey(f.advisory.severity))) &&
    (!flt.kev || f.advisory.kev || f.advisory.eukev)))
  let openF = $derived(filtered.filter((f) => OPEN.includes(f.status)))
  const uniq = (xs) => [...new Set(xs)].sort()
  let ctypes = $derived(uniq((findings ?? []).map((f) => f.component_type)))
  let kinds = $derived(uniq((findings ?? []).map((f) => f.kind)))
  let filterOn = $derived(JSON.stringify(flt) !== JSON.stringify(NO_FILTER))
  const toggleSev = (s) => (flt.sev = flt.sev.includes(s) ? flt.sev.filter((x) => x !== s) : [...flt.sev, s])

  // open findings grouped (by object, by component), top 10 by count, most severe first on ties
  function top(key, label, extra = () => ({})) {
    const g = new Map()
    for (const f of openF) {
      const k = key(f)
      if (!g.has(k)) g.set(k, { key: k, label: label(f), counts: {}, objs: new Set(), ...extra(f) })
      const r = g.get(k), s = sevKey(f.advisory.severity)
      r.counts[s] = (r.counts[s] ?? 0) + 1
      r.objs.add(f.product_id)
    }
    const score = (r) => SEV_ORDER.map((s) => String(r.counts[s] ?? 0).padStart(6, '0')).join('')
    const n = (r) => Object.values(r.counts).reduce((a, b) => a + b, 0)
    return [...g.values()].sort((a, b) => n(b) - n(a) || score(b).localeCompare(score(a))).slice(0, 10)
  }
  let byObject = $derived(top((f) => f.product_id, (f) => f.product, (f) => ({ onclick: () => (flt.product = String(f.product_id)) })))
  let byComponent = $derived(top((f) => f.component, (f) => f.component).map((r) => ({ ...r, sub: r.objs.size > 1 ? `in ${r.objs.size} oggetti` : '' })))
  let exploited = $derived(openF.filter((f) => f.advisory.kev || f.advisory.eukev).length)
  let epssHigh = $derived(openF.filter((f) => (f.advisory.epss ?? 0) >= 0.1).length)

  const open = (p) => p.releases[0]?.open ?? {}
  let totals = $derived.by(() => {
    const t = { objects: 0, components: 0, vulnerable: 0, risk: 0, missingDocs: 0, sev: Object.fromEntries(SEV_ORDER.map((s) => [s, 0])) }
    for (const p of products ?? []) {
      const o = open(p)
      t.objects++
      t.components += p.releases[0]?.components ?? 0
      t.risk += riskScore(o)
      t.missingDocs += p.documents.required - p.documents.uploaded
      if (Object.values(o).some(Boolean)) t.vulnerable++
      for (const [s, n] of Object.entries(o)) t.sev[sevKey(s)] += n
    }
    return t
  })
  let ranked = $derived((products ?? []).map((p) => ({ ...p, risk: riskScore(open(p)) }))
    .filter((p) => p.risk).toSorted((a, b) => b.risk - a.risk).slice(0, 10))
  let enabled = $derived(sources.filter((s) => s.enabled))
  let failing = $derived(enabled.filter((s) => s.status === 'errore' || s.members_error))
  let lastSync = $derived(enabled.map((s) => s.last_success_at).filter(Boolean).sort().at(-1))
</script>

<div class="page-head"><h1>Dashboard</h1></div>
<p class="muted">Situazione del portafoglio, dall'ultima revisione SBOM di ogni oggetto.</p>

{#if products}
  <div class="tiles">
    <a class="stat plain" href="#/products"><b>{num(totals.objects)}</b><span>Oggetti</span></a>
    <div class="stat"><b>{num(totals.components)}</b><span>Componenti</span></div>
    <div class="stat"><b>{num(totals.vulnerable)}</b><span>Oggetti vulnerabili</span></div>
    <div class="stat" title="Critiche × 10 + alte × 5 + medie × 3 + basse × 1 + non assegnate × 5"><b>{num(totals.risk)}</b><span>Rischio ereditato</span></div>
    <div class="stat"><b>{num(totals.missingDocs)}</b><span>Documenti mancanti</span></div>
  </div>

  <h2>Vulnerabilità</h2>
  <div class="filters">
    <label>Tipo oggetto <select bind:value={flt.kind}><option value="">tutti</option>{#each kinds as k}<option>{k}</option>{/each}</select></label>
    <label>Oggetto <select bind:value={flt.product}><option value="">tutti</option>
      {#each products.filter((p) => !flt.kind || p.kind === flt.kind) as p (p.id)}<option value={String(p.id)}>{p.name}</option>{/each}</select></label>
    <label>Tipo componente <select bind:value={flt.ctype}><option value="">tutti</option>{#each ctypes as t}<option>{t}</option>{/each}</select></label>
    <div class="chips" role="group" aria-label="Severità">
      {#each SEV_ORDER as s}<button class:on={flt.sev.includes(s)} onclick={() => toggleSev(s)} aria-pressed={flt.sev.includes(s)}>
        <i class="sw" style:background={SEV_COLOR[s]}></i>{SEV_LABEL[s]}</button>{/each}
    </div>
    <label class="check"><input type="checkbox" bind:checked={flt.kev} /> Solo sfruttate (KEV)</label>
    {#if filterOn}<button class="small link" onclick={() => (flt = { ...NO_FILTER })}>Azzera filtri</button>{/if}
  </div>

  {#if findings}
    <VulnChart findings={filtered} />
    <div class="tiles">
      <div class="stat" title="Aperte con CVE nel catalogo CISA KEV o EU KEV di ENISA"><b>{num(exploited)}</b><span>Aperte sfruttate (KEV)</span></div>
      <div class="stat" title="Probabilità di sfruttamento nei prossimi 30 giorni ≥ 10%"><b>{num(epssHigh)}</b><span>Aperte con EPSS ≥ 10%</span></div>
      <div class="stat"><b>{num(new Set(openF.map((f) => f.product_id)).size)}</b><span>Oggetti coinvolti</span></div>
    </div>
    <div class="grid2">
      <section><h2>Vulnerabilità aperte per oggetto</h2><SevBars rows={byObject} /></section>
      <section><h2>Componenti più vulnerabili</h2><SevBars rows={byComponent} /></section>
    </div>
  {:else}<p class="muted">Caricamento…</p>{/if}

  <div class="grid2">
    <section>
      <h2>Oggetti più a rischio</h2>
      <div class="table-wrap">
      <table>
        <thead><tr><th>Oggetto</th><th>Vulnerabilità aperte</th><th class="num">Rischio</th><th>Documenti</th></tr></thead>
        <tbody>
        {#each ranked as p (p.id)}
          <tr>
            <td><a href={`#/product/${p.id}`}><b>{p.name}</b></a> <span class="muted">{p.kind}</span></td>
            <td><SeverityCounts open={open(p)} /></td>
            <td class="num">{num(p.risk)}</td>
            <td>{#if p.documents.required}{p.documents.uploaded}/{p.documents.required}{:else}<span class="muted">—</span>{/if}</td>
          </tr>
        {:else}
          <tr><td colspan="4" class="muted">Nessun oggetto con vulnerabilità aperte.</td></tr>
        {/each}
        </tbody>
      </table>
      </div>
    </section>
    <section>
      <h2>Fonti</h2>
      <div class="card">
        <dl>
          <dt>Attive</dt><dd>{enabled.length}</dd>
          <dt>In errore</dt>
          <dd>{#if failing.length}<span class="pill err">{failing.length}</span>
            {#each failing as s, i}{i ? ', ' : ' '}<a href={`#/source/${s.id}`}>{s.name}</a>{/each}
            {:else}<span class="pill ok">nessuna</span>{/if}</dd>
          <dt>Ultimo aggiornamento</dt><dd>{ago(lastSync)}</dd>
        </dl>
        <p><a href="#/sources">Gestisci le fonti →</a></p>
      </div>
    </section>
  </div>
{/if}

<style>
  a.stat { text-decoration: none; color: inherit; }
  a.stat:hover { border-color: var(--accent); }
  .filters { display: flex; flex-wrap: wrap; gap: .5rem 1rem; align-items: flex-end; margin: .5rem 0; }
  .filters label { display: flex; flex-direction: column; gap: .15rem; font-size: .8rem; color: var(--muted); }
  .filters label.check { flex-direction: row; align-items: center; gap: .3rem; font-size: .85rem; color: inherit; }
  .chips button { display: inline-flex; align-items: center; }
</style>
