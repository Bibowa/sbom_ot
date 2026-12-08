<script>
  import { api, json, sevClass, epssText, epssClass } from './api.svelte.js'

  let { id } = $props()
  const STATUSES = ['in_triage', 'affected', 'not_affected', 'fixed', 'false_positive']

  let release = $state(null)
  let findings = $state([])
  let siblings = $state([])
  let suggestions = $state({}) // component id -> [{cpe, cpe_full, source, info}]
  let filter = $state('')
  let diffTo = $state('')
  let diff = $state(null)
  let scanning = $state(false)

  async function load() {
    release = await api(`/releases/${id}`)
    findings = await api(`/releases/${id}/findings`)
    const p = (await api('/products')).find((p) => p.id === release.product_id)
    siblings = p?.releases.filter((r) => r.id !== release.id) ?? []
  }

  async function scan() {
    scanning = true
    try { await api(`/releases/${id}/scan`, { method: 'POST' }); await load() } finally { scanning = false }
  }

  async function suggest(c) { suggestions[c.id] = await api(`/components/${c.id}/cpe-suggestions`) }

  async function setComponent(c, data) {
    Object.assign(c, await api(`/components/${c.id}`, json('PUT', data)))
    delete suggestions[c.id]
  }

  async function saveFinding(f) {
    try { Object.assign(f, await api(`/findings/${f.id}`, json('PUT', { status: f.status, justification: f.justification }))) }
    catch { /* shown in the error banner */ }
  }

  let shown = $derived(release?.components.filter((c) =>
    `${c.vendor} ${c.name} ${c.version} ${c.model} ${c.cpe} ${c.purl}`.toLowerCase().includes(filter.toLowerCase())) ?? [])
  // open first, then KEV, then EPSS, then CVSS: the order in which to triage
  const open = (f) => (['in_triage', 'affected'].includes(f.status) ? 1 : 0)
  const exploited = (f) => (f.advisory.kev || f.advisory.eukev ? 1 : 0) // CISA KEV or ENISA EU KEV
  let sorted = $derived(findings.toSorted((a, b) =>
    open(b) - open(a) || exploited(b) - exploited(a) || (b.advisory.epss ?? -1) - (a.advisory.epss ?? -1)
    || (b.advisory.cvss ?? 0) - (a.advisory.cvss ?? 0)))
  let counts = $derived({
    open: findings.filter(open).length,
    kev: findings.filter((f) => open(f) && exploited(f)).length,
    crit: findings.filter((f) => open(f) && (f.advisory.cvss ?? 0) >= 9).length,
  })

  load()
</script>

{#if release}
  <p><a href="#/products">← Prodotti</a></p>
  <h1>{release.product.name} v{release.version}</h1>
  <div class="row">
    <button class="primary" onclick={scan} disabled={scanning}>{scanning ? 'Scansione…' : 'Scansiona vulnerabilità'}</button>
    <span class="muted">Ultima scansione: {release.scan_status}</span>
    <a href={`/api/releases/${id}/export`} download={`${release.product.name}-${release.version}.cdx.json`}>Export CycloneDX + VEX</a>
    {#if siblings.length}
      <select bind:value={diffTo} aria-label="Confronta con">
        <option value="">Confronta con…</option>
        {#each siblings as r (r.id)}<option value={r.id}>v{r.version}</option>{/each}
      </select>
      <button onclick={async () => (diff = await api(`/releases/${id}/diff/${diffTo}`))} disabled={!diffTo}>Diff</button>
    {/if}
  </div>
  <p class="muted">La scansione confronta i componenti con il mirror locale delle fonti abilitate (pagina Fonti).</p>

  {#if diff}
    <section class="card">
      <h2>Differenze</h2>
      {#each diff.added as c}<div class="add">+ {c.vendor} {c.name} {c.version}</div>{/each}
      {#each diff.removed as c}<div class="del">− {c.vendor} {c.name} {c.version}</div>{/each}
      {#each diff.changed as c}<div>~ {c.vendor} {c.name}: {c.from} → {c.to}</div>{/each}
      {#if !diff.added.length && !diff.removed.length && !diff.changed.length}<p>Nessuna differenza.</p>{/if}
    </section>
  {/if}

  <h2>Componenti ({release.components.length})</h2>
  <input placeholder="Filtra…" bind:value={filter} />
  <div class="table-wrap">
  <table>
    <thead><tr><th>Produttore</th><th>Nome</th><th>Versione</th><th>Codice ordine</th><th>CPE</th><th>PURL</th><th>Licenze</th><th>Aperti</th></tr></thead>
    <tbody>
    {#each shown as c (c.id)}
      <tr>
        <td>{c.vendor}</td><td>{c.name} <span class="muted">{c.type}</span></td><td>{c.version}</td>
        <td><input value={c.model} onchange={(e) => setComponent(c, { model: e.target.value })} aria-label="Codice d'ordine" /></td>
        <td>
          <input value={c.cpe} onchange={(e) => setComponent(c, { cpe: e.target.value })} aria-label="CPE" class="wide" />
          {#if c.cpe_source}<span class="muted">({c.cpe_source})</span>{/if}
          <button class="link" onclick={() => suggest(c)}>suggerisci</button>
          {#if suggestions[c.id]}
            <ul>
              {#each suggestions[c.id] as s}
                <li>{#if s.cpe}<button class="link" onclick={() => setComponent(c, { cpe: s.cpe_full, cpe_source: s.source })}>{s.cpe_full}</button>{/if}
                  <span class="muted">[{s.source}] {s.info}</span></li>
              {:else}<li>Nessun candidato: inserisci la CPE a mano.</li>{/each}
            </ul>
          {/if}
        </td>
        <td><input value={c.purl} onchange={(e) => setComponent(c, { purl: e.target.value })} aria-label="PURL" /></td>
        <td>{c.licenses}</td>
        <td class="num">{#if c.open_findings}<span class="badge high">{c.open_findings}</span>{/if}</td>
      </tr>
    {/each}
    </tbody>
  </table>
  </div>

  <h2>Vulnerabilità ({findings.length})</h2>
  <div class="stats">
    <div class="stat"><b>{counts.open}</b><span>aperte (in triage / affected)</span></div>
    <div class="stat"><b class:err={counts.kev}>{counts.kev}</b><span>aperte sfruttate (CISA KEV / EU KEV)</span></div>
    <div class="stat"><b class:err={counts.crit}>{counts.crit}</b><span>aperte con CVSS ≥ 9</span></div>
  </div>
  <p class="muted">Ordinate per priorità: aperte, poi sfruttate attivamente (KEV), probabilità di sfruttamento (EPSS) e CVSS.</p>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Advisory</th><th>Severità</th><th class="num">EPSS</th><th>Componente</th><th>Fonte · match</th><th>Titolo</th><th>Stato</th><th>Giustificazione</th></tr></thead>
    <tbody>
    {#each sorted as f (f.id)}
      <tr style={open(f) ? '' : 'opacity:.65'}>
        <td class="nowrap"><a href={`#/advisory/${f.advisory.pk}`}>{f.advisory.id}</a>
          {#if f.advisory.kev}<span class="badge kev" title={`CISA KEV · scadenza ${f.advisory.kev_due}`}>KEV</span>{/if}
          {#if f.advisory.eukev}<span class="badge eukev" title={`EU KEV di ENISA · dal ${f.advisory.eukev_added}`}>EU KEV</span>{/if}
          {#if f.advisory.cves.length && f.advisory.cves[0] !== f.advisory.id}<div class="muted">{f.advisory.cves.slice(0, 3).join(', ')}{f.advisory.cves.length > 3 ? '…' : ''}</div>{/if}</td>
        <td class="nowrap"><span class="badge {sevClass(f.advisory.severity)}">{f.advisory.severity || 'N.D.'}{f.advisory.cvss != null ? ` ${f.advisory.cvss}` : ''}</span></td>
        <td class="num">{#if f.advisory.epss != null}<span class="badge {epssClass(f.advisory.epss)}">{epssText(f.advisory.epss)}</span>{/if}</td>
        <td>{f.component}</td>
        <td class="muted">{f.advisory.source} · {f.matched_by}</td>
        <td><div class="clip" title={f.advisory.title}>{f.advisory.title}</div></td>
        <td><select bind:value={f.status} onchange={() => saveFinding(f)} aria-label="Stato">
          {#each STATUSES as s}<option>{s}</option>{/each}</select></td>
        <td><input bind:value={f.justification} onchange={() => saveFinding(f)} aria-label="Giustificazione" /></td>
      </tr>
    {:else}
      <tr><td colspan="8" class="muted">Nessuna vulnerabilità: lancia la scansione.</td></tr>
    {/each}
    </tbody>
  </table>
  </div>
{/if}
