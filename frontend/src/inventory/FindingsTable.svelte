<script>
  // findings with triage (status + justification), most urgent first
  import { api, json, sevClass, epssText, epssClass, OPEN } from '../api.svelte.js'

  let { findings, showComponent = false } = $props()
  const STATUSES = ['in_triage', 'affected', 'not_affected', 'fixed', 'false_positive']

  async function save(f) {
    try { Object.assign(f, await api(`/findings/${f.id}`, json('PUT', { status: f.status, justification: f.justification }))) }
    catch { /* shown in the error banner */ }
  }

  // open first, then KEV, then EPSS, then CVSS: the order in which to triage
  const open = (f) => (OPEN.includes(f.status) ? 1 : 0)
  const exploited = (f) => (f.advisory.kev || f.advisory.eukev ? 1 : 0) // CISA KEV or ENISA EU KEV
  let sorted = $derived(findings.toSorted((a, b) =>
    open(b) - open(a) || exploited(b) - exploited(a) || (b.advisory.epss ?? -1) - (a.advisory.epss ?? -1)
    || (b.advisory.cvss ?? 0) - (a.advisory.cvss ?? 0)))
  let counts = $derived({
    open: findings.filter(open).length,
    kev: findings.filter((f) => open(f) && exploited(f)).length,
    crit: findings.filter((f) => open(f) && (f.advisory.cvss ?? 0) >= 9).length,
  })
</script>

<div class="stats">
  <div class="stat"><b>{counts.open}</b><span>aperte (in triage / affected)</span></div>
  <div class="stat"><b class:err={counts.kev}>{counts.kev}</b><span>aperte sfruttate (CISA KEV / EU KEV)</span></div>
  <div class="stat"><b class:err={counts.crit}>{counts.crit}</b><span>aperte con CVSS ≥ 9</span></div>
</div>
<p class="muted">Ordinate per priorità: aperte, poi sfruttate attivamente (KEV), probabilità di sfruttamento (EPSS) e CVSS.</p>
<div class="table-wrap">
<table>
  <thead><tr>{#if showComponent}<th>Componente</th>{/if}<th>Advisory</th><th>Severità</th><th class="num">EPSS</th>
    <th>Fonte · match</th><th>Titolo</th><th>Stato</th><th>Giustificazione</th></tr></thead>
  <tbody>
  {#each sorted as f (f.id)}
    <tr style={open(f) ? '' : 'opacity:.65'}>
      {#if showComponent}<td class="nowrap"><a href={`#/component/${f.component_id}`}>{f.component}</a></td>{/if}
      <td class="nowrap"><a href={`#/advisory/${f.advisory.pk}`}>{f.advisory.id}</a>
        {#if f.advisory.kev}<span class="badge kev" title={`CISA KEV · scadenza ${f.advisory.kev_due}`}>KEV</span>{/if}
        {#if f.advisory.eukev}<span class="badge eukev" title={`EU KEV di ENISA · dal ${f.advisory.eukev_added}`}>EU KEV</span>{/if}
        {#if f.advisory.cves.length && f.advisory.cves[0] !== f.advisory.id}<div class="muted">{f.advisory.cves.slice(0, 3).join(', ')}{f.advisory.cves.length > 3 ? '…' : ''}</div>{/if}</td>
      <td class="nowrap"><span class="badge {sevClass(f.advisory.severity)}">{f.advisory.severity || 'N.D.'}{f.advisory.cvss != null ? ` ${f.advisory.cvss}` : ''}</span></td>
      <td class="num">{#if f.advisory.epss != null}<span class="badge {epssClass(f.advisory.epss)}">{epssText(f.advisory.epss)}</span>{/if}</td>
      <td class="muted">{f.advisory.source} · {f.matched_by}</td>
      <td><div class="clip" title={f.advisory.title}>{f.advisory.title}</div></td>
      <td><select bind:value={f.status} onchange={() => save(f)} aria-label="Stato">
        {#each STATUSES as s}<option>{s}</option>{/each}</select></td>
      <td><input bind:value={f.justification} onchange={() => save(f)} aria-label="Giustificazione" /></td>
    </tr>
  {:else}
    <tr><td colspan={showComponent ? 8 : 7} class="muted">Nessuna vulnerabilità collegata.</td></tr>
  {/each}
  </tbody>
</table>
</div>
