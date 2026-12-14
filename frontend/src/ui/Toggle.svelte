<script>
  // on/off switch; with label the text sits on its left and is clickable. onchange receives the new boolean
  let { checked, onchange, label = '', title = undefined, 'aria-label': ariaLabel = undefined, disabled = false } = $props()
</script>

{#if label}
  <label class="toggle" {title}><span>{label}</span>
    <input type="checkbox" class="switch" {checked} {disabled} aria-label={ariaLabel} onchange={(e) => onchange(e.target.checked)} /></label>
{:else}
  <input type="checkbox" class="switch" {checked} {disabled} {title} aria-label={ariaLabel} onchange={(e) => onchange(e.target.checked)} />
{/if}
