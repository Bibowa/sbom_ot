<script>
  import Sev from '../ui/Sev.svelte'
  import Epss from '../ui/Epss.svelte'
  import { TRIAGE } from '../ui/theme.js'
  import FindingDialog from './FindingDialog.svelte'
  // findings with triage (status + justification), most urgent first
  import { api, json, OPEN } from '../api.svelte.js'

  // from: component id whose page shows the table, the advisory page links back to it
  let { findings, showComponent = false, from = '' } = $props()
  const needsReason = (f) => ['not_affected', 'false_positive'].includes(f.status)  // the server refuses them without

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
  // plain click: quick look with triage; ctrl/middle click still opens the full page
  let peek = $state(null)
  function look(e, f) {
    if (e.ctrlKey || e.metaKey || e.shiftKey) return
    e.preventDefault()
    peek = { queue: [...sorted], start: sorted.indexOf(f) }
  }
  let counts = $derived({
    open: findings.filter(open).length,
    kev: findings.filter((f) => open(f) && exploited(f)).length,
    crit: findings.filter((f) => open(f) && (f.advisory.cvss ?? 0) >= 9).length,
  })
</script>

<div class="stats">
  <div class="stat"><b>{counts.open}</b><span>aperte (da valutare o vulnerabili)</span></div>
  <div class="stat"><b class:err={counts.kev}>{counts.kev}</b><span>aperte sfruttate (CISA KEV / EU KEV)</span></div>
  <div class="stat"><b class:err={counts.crit}>{counts.crit}</b><span>aperte con CVSS ≥ 9</span></div>
</div>
<p class="muted">Ordinate per priorità: aperte, poi sfruttate attivamente (KEV), probabilità di sfruttamento (EPSS) e CVSS.
  <a href="#/flow/azioni">Cosa significano gli stati?</a></p>
<div class="table-wrap">
<table>
  <thead><tr>{#if showComponent}<th>Componente</th>{/if}<th>Advisory</th><th>Severità</th><th class="num">EPSS</th>
    <th>Fonte · match</th><th>Titolo</th><th>Stato</th><th>Giustificazione</th></tr></thead>
  <tbody>
  {#each sorted as f (f.id)}
    <tr style={open(f) ? '' : 'opacity:.65'}>
      {#if showComponent}<td class="nowrap"><a href={`#/component/${f.component_id}`}>{f.component}</a></td>{/if}
      <td class="nowrap"><a href={`#/advisory/${f.advisory.pk}${from && `/${from}`}`} onclick={(e) => look(e, f)}>{f.advisory.id}</a>
        {#if f.advisory.kev}<span class="badge kev" title={`CISA KEV · scadenza ${f.advisory.kev_due}`}>KEV</span>{/if}
        {#if f.advisory.eukev}<span class="badge eukev" title={`EU KEV di ENISA · dal ${f.advisory.eukev_added}`}>EU KEV</span>{/if}
        {#if f.advisory.cves.length && f.advisory.cves[0] !== f.advisory.id}<div class="muted">{f.advisory.cves.slice(0, 3).join(', ')}{f.advisory.cves.length > 3 ? '…' : ''}</div>{/if}</td>
      <td class="nowrap"><Sev severity={f.advisory.severity} cvss={f.advisory.cvss} /></td>
      <td class="num"><Epss value={f.advisory.epss} /></td>
      <td class="muted">{f.advisory.source} · {f.matched_by}</td>
      <td><div class="clip" title={f.advisory.title}>{f.advisory.title}</div></td>
      <td><select class="pill {TRIAGE[f.status][1]}" bind:value={f.status} onchange={() => save(f)} aria-label="Stato">
        {#each Object.entries(TRIAGE) as [s, [label]]}<option value={s}>{label}</option>{/each}</select></td>
      <td><input bind:value={f.justification} onchange={() => save(f)} aria-label="Giustificazione" placeholder={needsReason(f) ? 'obbligatoria' : ''} required={needsReason(f)} /></td>
    </tr>
  {:else}
    <tr><td colspan={showComponent ? 8 : 7} class="muted">Nessuna vulnerabilità collegata.</td></tr>
  {/each}
  </tbody>
</table>
</div>
{#if peek}<FindingDialog {...peek} onclose={() => (peek = null)} />{/if}
