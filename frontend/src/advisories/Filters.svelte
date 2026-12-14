<script>
  import Tag from '../ui/Tag.svelte'
  import { num } from '../api.svelte.js'
  import { SEVERITIES } from '../ui/theme.js'

  let { f = $bindable(), more = $bindable(), summary, advancedOn, reload, later } = $props()

  const EPSS_STEPS = [['', 'qualsiasi'], ['0.01', '≥ 1%'], ['0.05', '≥ 5%'], ['0.1', '≥ 10%'], ['0.5', '≥ 50%']]
  const toggle = (k, v) => { f[k] = f[k] === v ? '' : v; reload() }
  const toggleSev = (s) => { f.severity = f.severity.includes(s) ? f.severity.filter((x) => x !== s) : [...f.severity, s]; reload() }
  const flag = (k) => { f[k] = !f[k]; reload() }
</script>

<div class="row chips">
  <strong>Severità</strong>
  {#each SEVERITIES as s}
    <button class:on={f.severity.includes(s)} onclick={() => toggleSev(s)}>{s} · {num(summary.severities[s] ?? 0)}</button>
  {/each}
</div>
<div class="row chips">
  <strong>Categoria</strong>
  {#each Object.entries(summary.categories) as [c, n]}
    <button class:on={f.category === c} onclick={() => toggle('category', c)}><Tag value={c} /> {num(n)}</button>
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

<style>
  .adv { display: flex; flex-wrap: wrap; gap: .6rem 1.4rem; padding: .5rem 0 .3rem; border-top: 1px dashed var(--line); margin-top: .4rem; }
  .adv label { display: flex; align-items: center; gap: .35rem; font-size: .9rem; }
</style>
