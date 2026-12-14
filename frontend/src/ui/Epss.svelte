<script>
  // EPSS badge (exploitation, violet): nothing when the CVE has no score; pct = percentile 0..1
  import { epssText, epssClass } from './theme.js'
  let { value, pct = null } = $props()
</script>

{#if value != null}<span class="badge {epssClass(value)}" title={pct != null ? `percentile ${Math.round(pct * 100)}` : undefined}>{epssText(value)}</span>{/if}
