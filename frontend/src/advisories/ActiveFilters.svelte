<script>
  import { epssText } from '../ui/theme.js'
  import { sevText } from './filters.js'

  let { f, active, sources, onclear, onreset, onsave } = $props()

  const srcName = (id) => sources.find((s) => String(s.id) === String(id))?.name ?? id
  const LABEL = {
    q: (v) => `“${v}”` + (f.scope === 'all' ? ' (anche descrizione)' : ''), category: (v) => `categoria: ${v}`,
    source_id: (v) => `fonte: ${srcName(v)}`, type: (v) => `tipo: ${v.toUpperCase()}`, severity: (v) => v.map(sevText).join(' + '),
    kev: () => 'sfruttate (KEV)', eukev: () => 'EU KEV', epss_min: (v) => `EPSS ≥ ${epssText(+v)}`, cvss_min: (v) => `CVSS ≥ ${v}`, cvss_max: (v) => `CVSS ≤ ${v}`,
    published_from: (v) => `dal ${v}`, published_to: (v) => `al ${v}`, cwe: (v) => `CWE-${String(v).replace(/\D/g, '')}`,
    vector: (v) => `vettore ${v.toUpperCase()}`, with_findings: () => 'nei miei prodotti',
  }
  let chips = $derived(Object.keys(active).filter((k) => LABEL[k]).map((k) => [k, LABEL[k](f[k])]))
</script>

{#if chips.length}
  {#each chips as [k, t] (k)}<span class="pill">{t}<button class="x" onclick={() => onclear(k)} aria-label={`Rimuovi ${t}`}>×</button></span>{/each}
  <button class="link" onclick={onreset}>Azzera tutto</button>
  <button class="link" onclick={onsave} title="Salva questi filtri tra le ricerche (in questo browser)">★ Salva ricerca</button>
{/if}

<style>
  .pill .x { background: none; border: 0; cursor: pointer; padding: 0 0 0 .2rem; color: inherit; font-size: .95rem; line-height: 1; }
</style>
