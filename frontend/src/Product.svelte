<script>
  import Tag from './ui/Tag.svelte'
  import FilePick from './ui/FilePick.svelte'
  // an inventory object (machine, plant, software), laid out as a Dependency-Track project: header with the SBOM
  // revision and its risk, then tabs: overview (details, chart, revisions), components, vulnerabilities, documents
  import { api, json, when, num, riskScore } from './api.svelte.js'
  import { SEV_ORDER, sevKey } from './ui/theme.js'
  import VulnChart from './inventory/VulnChart.svelte'
  import SeverityCounts from './inventory/SeverityCounts.svelte'
  import FindingsTable from './inventory/FindingsTable.svelte'
  import ObjectForm from './inventory/ObjectForm.svelte'
  import ObjectDocuments from './inventory/ObjectDocuments.svelte'

  let { id, rid = '' } = $props()

  let product = $state(null)
  let release = $state(null)
  let findings = $state([])
  let editing = $state(false)
  // the tab survives a visit to a component and back (per object, this browser tab only)
  let tab = $state(sessionStorage[`tab${id}`] ?? 'overview')
  $effect(() => { sessionStorage[`tab${id}`] = tab })
  let filter = $state('')
  const NOF = { vendor: '', type: '', vuln: '', ident: '', device: '' }
  let f = $state({ ...NOF })  // component filters, next to the text search
  let busy = $state('')
  let diffTo = $state('')
  let diff = $state(null)

  async function load() {
    product = await api(`/products/${id}`)
    const r = rid || product.releases[0]?.id
    if (!r) { release = null; findings = []; return }
    ;[release, findings] = await Promise.all([api(`/releases/${r}`), api(`/releases/${r}/findings`)])
  }
  const goRelease = (r) => (location.hash = `#/product/${id}/${r}`)

  async function save(data) {
    const dropped = product.documents.filter((d) => d.file_name && !data.documents.includes(d.doc_type_id))
    if (dropped.length && !confirm(`Rimuovere ${dropped.map((d) => d.name).join(', ')} con il file già caricato?`)) return
    await api(`/products/${id}`, json('PUT', data))
    editing = false
    await load()
  }
  async function remove() {
    if (!confirm(`Eliminare "${product.name}" con tutte le revisioni SBOM e il triage?`)) return
    await api(`/products/${id}`, { method: 'DELETE' })
    location.hash = '#/products'
  }

  // catalog device from a component; the server returns the existing one when already there
  async function makeDevice(c) {
    const d = await api(`/components/${c.id}/device`, { method: 'POST' })
    c.device_id = d.id
    c.device_name = d.name
    if (d.created && confirm(`Dispositivo "${d.name}" creato. Aprirlo per aggiungere foto e categoria?`)) location.hash = `#/device/${d.id}`
  }

  async function scan() {
    busy = 'scan'
    try { await api(`/releases/${release.id}/scan`, { method: 'POST' }); await load() } finally { busy = '' }
  }
  // an object scanned in parts (e.g. two PRONETA scans): the next SBOM is added to the shown revision;
  // components already there (same bom-ref, e.g. the MAC of a device) are skipped
  let merge = $state(false)
  let imported = $state('')
  async function importRevision(e) {
    e.preventDefault()
    busy = 'import'
    try {
      const r = await api(`/products/${id}/releases`, { method: 'POST', body: new FormData(e.target) })
      await api(`/releases/${r.id}/scan`, { method: 'POST' })
      imported = merge ? `Aggiunti ${r.added} componenti alla rev. ${r.version}, ${r.skipped} già presenti.` : ''
      e.target.reset()
      merge = false
      rid ? goRelease(r.id) : await load()
    } finally { busy = '' }
  }
  async function removeRevision() {
    if (!confirm(`Eliminare la revisione ${release.version} e il suo triage?`)) return
    await api(`/releases/${release.id}`, { method: 'DELETE' })
    location.hash = `#/product/${id}`
    if (!rid) load()
  }

  // most exposed components first: critical, then high, …, then name
  const rank = (c) => SEV_ORDER.map((s) => Object.entries(c.open).filter(([k]) => sevKey(k) === s).reduce((a, [, n]) => a + n, 0))
  const VULN = { open: (r) => r.some((n) => n), crit: (r) => r[0] + r[1] > 0, none: (r) => !r.some((n) => n) }
  const IDENT = { cpe: (c) => c.cpe, nocpe: (c) => !c.cpe, purl: (c) => c.purl }
  const DEVICE = { linked: (c) => c.device_id, review: (c) => !c.device_id && ['review', 'new'].includes(c.device_status), none: (c) => !c.device_id }
  const opts = (k) => [...new Set((release?.components ?? []).map((c) => c[k]).filter(Boolean))].sort()
  let vendors = $derived(opts('vendor'))
  let types = $derived(opts('type'))
  let filtering = $derived(!!filter || Object.values(f).some(Boolean))
  // column sort: null = default (most exposed first); text columns start ascending, vulnerabilities descending
  const COLS = [['name', 'Componente'], ['version', 'Versione'], ['vendor', 'Produttore'], ['type', 'Tipo'], ['model', 'Codice ordine'],
    ['ident', 'Identificativi'], ['vulns', 'Vulnerabilità aperte'], ['device', 'Dispositivo']]
  let sort = $state(null)
  let dir = $state(1)
  function sortBy(k) {
    if (sort === k) dir = -dir
    else { sort = k; dir = k === 'vulns' ? -1 : 1 }
  }
  const byRank = (a, b) => { const ra = rank(a), rb = rank(b); return ra.reduce((d, n, i) => d || n - rb[i], 0) }
  const text = (c, k) => k === 'ident' ? [c.cpe && 'CPE', c.purl && 'PURL'].filter(Boolean).join(' ') : k === 'device' ? c.device_name ?? '' : c[k] ?? ''
  const cmp = (a, b) => sort === 'vulns' ? byRank(a, b) : text(a, sort).localeCompare(text(b, sort), 'it', { numeric: true, sensitivity: 'base' })
  let shown = $derived((release?.components ?? [])
    .filter((c) => `${c.vendor} ${c.name} ${c.version} ${c.model} ${c.cpe} ${c.purl} ${c.tag}`.toLowerCase().includes(filter.toLowerCase()))
    .filter((c) => (!f.vendor || c.vendor === f.vendor) && (!f.type || c.type === f.type) &&
      (!f.vuln || VULN[f.vuln](rank(c))) && (!f.ident || IDENT[f.ident](c)) && (!f.device || DEVICE[f.device](c)))
    .toSorted((a, b) => (sort ? dir * cmp(a, b) : -byRank(a, b)) || a.name.localeCompare(b.name)))
  // tree: the firmware right under its device; a child shown without its parent is a root. A module (I/O card of a
  // station) is a device of its own: a row at the top level that says where it is mounted
  function mounted(c) {
    const p = c.type === 'device' && c.parent_id && release.components.find((x) => x.id === c.parent_id)
    const slot = /-slot([^-]+)-/.exec(c.ref ?? '')?.[1]
    return p ? `montato su ${p.name}${slot ? `, slot ${slot}` : ''}` : ''
  }
  let tree = $derived.by(() => {
    const ids = new Set(shown.map((c) => c.id)), kids = new Map(), out = []
    const nested = (c) => c.type !== 'device' && ids.has(c.parent_id)
    for (const c of shown) if (nested(c)) kids.set(c.parent_id, [...(kids.get(c.parent_id) ?? []), c])
    const walk = (c, depth) => { out.push({ c, depth }); for (const k of kids.get(c.id) ?? []) walk(k, depth + 1) }
    for (const c of shown) if (!nested(c)) walk(c, 0)
    return out
  })

  load()
</script>

{#if product}
  {@const sum = product.releases.find((r) => r.id === release?.id)}
  <div class="crumbs"><a href="#/products">Oggetti</a> › {product.name}</div>
  <div class="page-head">
    <h1>{product.name}</h1><Tag value={product.kind} />
    {#if product.order_ref}<span class="muted">Commessa <b>{product.order_ref}</b></span>{/if}
    {#if release}
      <select value={release.id} onchange={(e) => goRelease(e.target.value)} aria-label="Revisione SBOM">
        {#each product.releases as r (r.id)}<option value={r.id}>rev. {r.version} · {when(r.created_at).slice(0, 10)}</option>{/each}
      </select>
    {/if}
    <span class="spacer"></span>
    {#if release}
      <button class="primary small" onclick={scan} disabled={!!busy}>{busy === 'scan' ? 'Scansione…' : 'Scansiona'}</button>
      <a class="button small" href={`/api/releases/${release.id}/export`} download={`${product.name}-${release.version}.cdx.json`}>Export CycloneDX + VEX</a>
    {/if}
  </div>
  {#if release && sum}
    <div class="row summary">
      <SeverityCounts open={sum.open} resolved={sum.resolved} />
      <span class="muted">· rischio <b>{num(riskScore(sum.open))}</b> · {release.components.length} componenti · {release.sbom_format} · scansione: {release.scan_status}</span>
    </div>
  {/if}

  <div class="tabs" role="tablist">
    <button role="tab" aria-selected={tab === 'overview'} class:on={tab === 'overview'} onclick={() => (tab = 'overview')}>Panoramica</button>
    {#if release}
      <button role="tab" aria-selected={tab === 'components'} class:on={tab === 'components'} onclick={() => (tab = 'components')}>Componenti ({release.components.length})</button>
      <button role="tab" aria-selected={tab === 'findings'} class:on={tab === 'findings'} onclick={() => (tab = 'findings')}>Vulnerabilità ({findings.length})</button>
    {/if}
    <button role="tab" aria-selected={tab === 'documents'} class:on={tab === 'documents'} onclick={() => (tab = 'documents')}>
      Documenti ({product.documents.filter((d) => d.file_name).length}/{product.documents.length})</button>
  </div>

  {#if tab === 'documents'}
    <ObjectDocuments pid={id} bind:documents={product.documents} />
  {:else if tab === 'components' && release}
    <div class="toolbar">
      <input type="search" placeholder="Cerca nome, versione, CPE…" bind:value={filter} aria-label="Cerca componente" style="flex:1 1 14rem; min-width:0" />
      <select bind:value={f.vendor} aria-label="Produttore"><option value="">Tutti i produttori</option>{#each vendors as v}<option>{v}</option>{/each}</select>
      <select bind:value={f.type} aria-label="Tipo"><option value="">Tutti i tipi</option>{#each types as v}<option>{v}</option>{/each}</select>
      <select bind:value={f.vuln} aria-label="Vulnerabilità">
        <option value="">Vulnerabilità: tutte</option><option value="open">Con vulnerabilità aperte</option>
        <option value="crit">Con critiche o alte</option><option value="none">Senza vulnerabilità aperte</option></select>
      <select bind:value={f.ident} aria-label="Identificativi">
        <option value="">Identificativi: tutti</option><option value="cpe">Con CPE</option><option value="nocpe">Senza CPE</option><option value="purl">Con PURL</option></select>
      <select bind:value={f.device} aria-label="Dispositivo">
        <option value="">Dispositivo: tutti</option><option value="linked">Collegato</option>
        <option value="review">Da rivedere / nuovo</option><option value="none">Non collegato</option></select>
      {#if filtering}<span class="muted">{shown.length} di {release.components.length}</span>
        <button class="small" onclick={() => { filter = ''; f = { ...NOF } }}>Azzera</button>{/if}
    </div>
    <div class="row">
      <a class="button small" href={`#/add-component/${release.id}`}>+ Aggiungi componente</a>
      {#if release.components.some((c) => !c.cpe)}
        <a class="button small" href={`#/cpe-auto/${release.id}`}>Assegna CPE automaticamente ({release.components.filter((c) => !c.cpe).length} senza CPE)</a>
      {/if}
    </div>
    <div class="table-wrap">
    <table>
      <thead><tr>
        {#each COLS as [k, label]}
          <th aria-sort={sort === k ? (dir > 0 ? 'ascending' : 'descending') : undefined}>
            <button class="sort" onclick={() => sortBy(k)} title="Ordina">{label}{sort === k ? (dir > 0 ? ' ▲' : ' ▼') : ''}</button></th>
        {/each}
      </tr></thead>
      <tbody>
      {#each tree as { c, depth } (c.id)}
        <tr class:child={depth}>
          <td style:padding-left={depth ? `${0.6 + depth * 1.4}rem` : undefined}>{#if depth}<span class="branch" aria-hidden="true">└</span>{/if}<a href={`#/component/${c.id}`}><b>{c.name}</b></a>{#if c.tag}<div class="muted">{c.tag}</div>{/if}{#if mounted(c)}<div class="muted">{mounted(c)}</div>{/if}</td>
          <td>{c.version}</td><td>{c.vendor}</td><td><Tag value={c.type} /></td><td>{c.model}</td>
          <td class="muted">{[c.cpe && 'CPE', c.purl && 'PURL'].filter(Boolean).join(' · ') || '—'}</td>
          <td><a href={`#/component/${c.id}`} class="plain"><SeverityCounts open={c.open} resolved={c.findings - c.open_findings} /></a></td>
          <td class="nowrap">
            {#if c.device_id}<a href={`#/device/${c.device_id}`}>{c.device_name}</a>
            {:else if c.device_status === 'review'}<a href="#/devices/review" class="pill queue">da rivedere</a>
            {:else if c.device_status === 'new'}<a href="#/devices/review" class="pill run" title="Non è nel catalogo">nuovo</a>
            {:else if c.device_status === 'ignored'}<span class="muted">ignorato</span>
            {:else if c.type === 'device'}<button class="small" onclick={() => makeDevice(c)} title="Aggiungi alla lista dispositivi con nome, produttore, codice d'ordine e CPE del componente">+ Crea dispositivo</button>{/if}
          </td>
        </tr>
      {:else}
        <tr><td colspan="8" class="muted">{filtering ? 'Nessun componente corrisponde ai filtri.' : 'Nessun componente.'}</td></tr>
      {/each}
      </tbody>
    </table>
    </div>
  {:else if tab === 'findings' && release}
    <FindingsTable {findings} showComponent />
  {:else}
    <div class="grid2">
      <section class="card">
        <div class="row"><strong>Dettagli</strong><span class="spacer"></span>
          <button class="small" onclick={() => (editing = !editing)}>{editing ? 'Annulla' : 'Modifica'}</button>
          <button class="small link danger" onclick={remove}>Elimina oggetto</button></div>
        {#if editing}
          <ObjectForm value={product} onsave={save} label="Salva" />
        {:else}
          <dl>
            <dt>Tipo</dt><dd>{product.kind}</dd>
            <dt>Commessa</dt><dd>{product.order_ref || '—'}</dd>
            <dt>Cliente</dt><dd>{#if product.customer_id}<a href={`#/customer/${product.customer_id}`}>{product.customer}</a>{:else}—{/if}</dd>
            <dt>Descrizione</dt><dd>{product.description || '—'}</dd>
          </dl>
          {#if product.notes}<p class="notes">{product.notes}</p>{/if}
        {/if}
      </section>

      <section class="card">
        <strong>Revisioni SBOM</strong>
        {#if release}
          <p class="row"><span class="muted">Mostrata: rev. <b>{release.version}</b></span>
            <button class="small link danger" onclick={removeRevision}>Elimina revisione</button></p>
        {:else}<p class="muted">Nessuna SBOM importata.</p>{/if}
        <form onsubmit={importRevision} class="row">
          {#if merge}<input type="hidden" name="version" value={release.version} /><input type="hidden" name="merge" value="true" />
          {:else}<input name="version" placeholder="Nuova revisione (es. 1.1)" required />{/if}
          <FilePick name="file" accept=".json" required label="Scegli SBOM" ariaLabel="Scegli SBOM CycloneDX o SPDX JSON" />
          <button disabled={!!busy}>{busy === 'import' ? 'Importazione…' : 'Importa e scansiona'}</button>
          {#if release}<label class="muted" title="Per oggetti scansionati in più parti: i componenti già presenti (stesso bom-ref, es. MAC) non vengono duplicati">
            <input type="checkbox" bind:checked={merge} /> aggiungi alla rev. {release.version}</label>{/if}
        </form>
        {#if imported}<p class="muted">{imported}</p>{/if}
        {#if product.releases.length > 1 && release}
          <div class="row">
            <select bind:value={diffTo} aria-label="Confronta con">
              <option value="">Confronta con…</option>
              {#each product.releases.filter((r) => r.id !== release.id) as r (r.id)}<option value={r.id}>{r.version}</option>{/each}
            </select>
            <button class="small" onclick={async () => (diff = await api(`/releases/${diffTo}/diff/${release.id}`))} disabled={!diffTo}>Differenze</button>
          </div>
          {#if diff}
            {#each diff.added as c}<div class="add">+ {c.vendor} {c.name} {c.version}</div>{/each}
            {#each diff.removed as c}<div class="del">− {c.vendor} {c.name} {c.version}</div>{/each}
            {#each diff.changed as c}<div>~ {c.vendor} {c.name}: {c.from} → {c.to}</div>{/each}
            {#if !diff.added.length && !diff.removed.length && !diff.changed.length}<p class="muted">Nessuna differenza.</p>{/if}
          {/if}
        {/if}
      </section>
    </div>

    {#if release}
      <h2>Vulnerabilità nel tempo</h2>
      <VulnChart {findings} />
    {/if}
  {/if}
{/if}

<style>
  .branch { color: var(--ink-2); margin-right: .4rem; }
  tr.child td { background: color-mix(in srgb, var(--panel-2) 45%, transparent); }
  .summary { margin-top: 0; }
  .notes { white-space: pre-wrap; background: var(--bg); border-left: 3px solid var(--line-2); padding: .4rem .8rem; }
  .plain { text-decoration: none; }
</style>
