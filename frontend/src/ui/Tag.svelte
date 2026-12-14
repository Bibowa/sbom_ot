<script>
  // category / type tag: cool hue derived from the text, so the same category always has the same colour
  import { catHue } from './theme.js'
  let { value } = $props()
</script>

{#if value}<span class="tag" style:--h={catHue(value)}>{value}</span>{/if}
