<script>
  // open findings of a component / object as one badge per severity: CRIT 2  HIGH 5 …
  import { SEV_ORDER, sevKey, sevClass } from '../api.svelte.js'

  let { open = {}, resolved = 0 } = $props()
  const SHORT = { CRITICAL: 'CRIT', HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW', 'N.D.': 'N.D.' }
  let counts = $derived(Object.entries(open).reduce((a, [s, n]) => ((a[sevKey(s)] = (a[sevKey(s)] ?? 0) + n), a), {}))
</script>

<span class="sevs">
  {#each SEV_ORDER.filter((s) => counts[s]) as s}<span class="badge {sevClass(s)}" title={`${counts[s]} aperte con severità ${s}`}>{SHORT[s]} {counts[s]}</span>{/each}
  {#if !Object.keys(counts).length}<span class="muted">nessuna aperta</span>{/if}
  {#if resolved}<span class="muted" title="Risolte, non affette o falsi positivi">· {resolved} risolte</span>{/if}
</span>

<style>
  .sevs { display: inline-flex; gap: .25rem; flex-wrap: wrap; align-items: center; }
</style>
