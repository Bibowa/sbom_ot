<script>
  import Dropdown from '../ui/Dropdown.svelte'
  import Sev from '../ui/Sev.svelte'
  import Tag from '../ui/Tag.svelte'
  import { num } from '../api.svelte.js'
  import { SEVERITIES } from '../ui/theme.js'
  import { daysAgo, sevText } from './filters.js'

  let { f = $bindable(), summary, sources, reload, later } = $props()

  const EPSS_STEPS = [['', 'Tutti'], ['0.01', '≥ 1%'], ['0.05', '≥ 5%'], ['0.1', '≥ 10%'], ['0.5', '≥ 50%']]
  const PERIODS = [[7, '7 giorni'], [30, '30 giorni'], [90, '90 giorni'], [365, '1 anno']]
  const TYPES = [['', 'Tutti'], ['nvd', 'NVD'], ['csaf', 'CSAF'], ['hms', 'HMS (PDF)'], ['osv', 'OSV']]
  const FLAGS = [['kev', 'KEV', 'Sfruttate attivamente: catalogo CISA KEV o dump KEV di ENISA'],
    ['eukev', 'EU KEV', "Nell'elenco EU KEV di ENISA (vulnerabilità sfruttate, vista europea)"],
    ['with_findings', 'Nei miei prodotti', 'Advisory che hanno almeno un finding nei prodotti']]

  const set = (k, v) => { f[k] = v; reload() }
  const toggle = (k, v) => set(k, f[k] === v ? '' : v)
  const toggleSev = (s) => set('severity', f.severity.includes(s) ? f.severity.filter((x) => x !== s) : [...f.severity, s])
  const isPeriod = (n) => f.published_from === daysAgo(n) && !f.published_to
  const has = (v) => v !== '' && v != null
  function period(n) {
    f.published_from = isPeriod(n) ? '' : daysAgo(n)
    f.published_to = ''
    reload()
  }

  // how many filters are set in each menu; the chips above the table say which
  const count = (...ks) => ks.filter((k) => has(f[k])).length || ''
</script>

<Dropdown label="Severità" value={f.severity.length || ''}>
  {#each SEVERITIES as s}
    <button class="opt" class:on={f.severity.includes(s)} aria-pressed={f.severity.includes(s)} onclick={() => toggleSev(s)}>
      <Sev severity={s}>{sevText(s)}</Sev><span class="n">{num(summary.severities[s] ?? 0)}</span></button>
  {/each}
</Dropdown>
<Dropdown label="Categoria" value={count('category')}>
  {#each Object.entries(summary.categories) as [c, n]}
    <button class="opt" class:on={f.category === c} aria-pressed={f.category === c} onclick={() => toggle('category', c)}>
      <Tag value={c} /><span class="n">{num(n)}</span></button>
  {/each}
</Dropdown>
<select class="source" class:on={f.source_id} bind:value={f.source_id} onchange={reload} aria-label="Fonte">
  <option value="">Tutte le fonti</option>
  {#each sources as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
</select>
<Dropdown label="Punteggio" value={count('cvss_min', 'cvss_max', 'epss_min')}>
  <div class="opt-head">CVSS</div>
  <div class="field">da <input type="number" min="0" max="10" step="0.1" class="narrow" bind:value={f.cvss_min} oninput={later} aria-label="CVSS minimo" />
    a <input type="number" min="0" max="10" step="0.1" class="narrow" bind:value={f.cvss_max} oninput={later} aria-label="CVSS massimo" /></div>
  <div class="opt-head">EPSS: probabilità di sfruttamento</div>
  <div class="field chips">{#each EPSS_STEPS as [v, t]}<button class:on={f.epss_min === v} aria-pressed={f.epss_min === v} onclick={() => set('epss_min', v)}>{t}</button>{/each}</div>
</Dropdown>
<Dropdown label="Pubblicazione" value={count('published_from', 'published_to')}>
  <div class="opt-head">Ultimi</div>
  <div class="field chips">{#each PERIODS as [n, t]}<button class:on={isPeriod(n)} aria-pressed={isPeriod(n)} onclick={() => period(n)}>{t}</button>{/each}</div>
  <div class="opt-head">Intervallo</div>
  <div class="field">dal <input type="date" bind:value={f.published_from} onchange={reload} aria-label="Pubblicato dal" />
    al <input type="date" bind:value={f.published_to} onchange={reload} aria-label="Pubblicato al" /></div>
</Dropdown>
<Dropdown label="Altro" value={count('type', 'cwe', 'vector')}>
  <div class="opt-head">Formato della fonte</div>
  <div class="field chips">{#each TYPES as [v, t]}<button class:on={f.type === v} aria-pressed={f.type === v} onclick={() => set('type', v)}>{t}</button>{/each}</div>
  <label><span class="opt-head">CWE</span><span class="field"><input placeholder="es. 79" bind:value={f.cwe} oninput={later} /></span></label>
  <label title="Parti del vettore CVSS che devono esserci tutte"><span class="opt-head">Vettore CVSS</span>
    <span class="field"><input placeholder="AV:N PR:N (rete, senza privilegi)" bind:value={f.vector} oninput={later} /></span></label>
</Dropdown>
{#each FLAGS as [k, t, title]}
  <button class="flag" class:on={f[k]} aria-pressed={f[k]} onclick={() => set(k, !f[k])} {title}>{t}</button>
{/each}

<style>
  .n { margin-left: auto; color: var(--muted); font-variant-numeric: tabular-nums; }
  .field { display: flex; align-items: center; flex-wrap: wrap; gap: .4rem; padding: 0 .5rem .5rem; }
  label .field input { width: 100%; }
  .source, .flag { border-radius: var(--radius); color: var(--ink-2); font-weight: 500; }
  .source { max-width: 14rem; padding-block: .4rem; }
  .source.on, .flag.on { background: var(--accent-bg); border-color: var(--accent); color: var(--accent); }
  .source option { background: var(--panel-2); color: var(--ink); }
</style>
