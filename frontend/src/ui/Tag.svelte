<script>
  // category / type tag: hue from the text (fixed per component type); component types show an icon instead of the dot
  import { catHue } from './theme.js'
  import Icon from '../Icon.svelte'
  let { value } = $props()
  const ICON = { device: 'devices', firmware: 'binary', 'operating-system': 'monitor', application: 'window',
    library: 'book', framework: 'layers', container: 'objects', file: 'documents' }
  const icon = $derived(ICON[String(value).toLowerCase()])
</script>

{#if value}<span class="tag" class:has-icon={icon} style:--h={catHue(value)}>{#if icon}<Icon name={icon} />{/if}{value}</span>{/if}
