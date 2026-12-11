<script>
  import { when, sevClass, epssText, epssClass } from '../api.svelte.js'

  let { items, loading, sort, dir, onsort } = $props()

  const COLS = [['id', 'ID'], ['severity', 'Severità'], ['cvss', 'CVSS', 'num'], ['epss', 'EPSS', 'num'], ['title', 'Titolo'],
    ['source', 'Fonte'], ['published', 'Pubblicato'], ['modified', 'Modificato'], [null, 'Finding', 'num']]
</script>

<div class="table-wrap" class:dim={loading}>
<table>
  <thead><tr>
    {#each COLS as [k, t, cls]}
      <th class={cls} class:sortable={k} aria-sort={sort === k ? (dir === 'asc' ? 'ascending' : 'descending') : undefined}>
        {#if k}<button class="sort" onclick={() => onsort(k)} title="Ordina">{t}{sort === k ? (dir === 'asc' ? ' ▲' : ' ▼') : ''}</button>{:else}{t}{/if}
      </th>
    {/each}
  </tr></thead>
  <tbody>
  {#each items as a (a.pk)}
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
    <tr><td colspan={COLS.length} class="muted">{loading ? 'Caricamento…' : 'Nessun advisory con questi filtri.'}</td></tr>
  {/each}
  </tbody>
</table>
</div>

<style>
  th .sort { background: none; border: 0; padding: 0; font: inherit; color: inherit; text-transform: inherit; letter-spacing: inherit; cursor: pointer; }
  th .sort:hover { color: var(--accent); background: none; }
  .dim { opacity: .6; transition: opacity .15s; }
</style>
