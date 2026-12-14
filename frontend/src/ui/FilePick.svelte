<script>
  // file input shown as a site button plus the chosen name; the real input stays in the form (name, required,
  // validation bubble), just invisible. Inside a <label> the button is its control, so the caption opens it too.
  let { name = undefined, accept = undefined, required = false, disabled = false, multiple = false,
        label = 'Scegli file', small = false, ariaLabel = undefined, onpick = undefined } = $props()
  let input = $state(), chosen = $state('')
  $effect(() => {  // a form reset empties the shown name too
    const f = input?.form
    if (!f) return
    const clear = () => (chosen = '')
    f.addEventListener('reset', clear)
    return () => f.removeEventListener('reset', clear)
  })
</script>

<span class="file-pick">
  <button type="button" class:small {disabled} aria-label={ariaLabel} onclick={() => input.click()}>{label}</button>
  <span class="muted">{chosen || 'Nessun file scelto'}</span>
  <input bind:this={input} type="file" {name} {accept} {required} {disabled} {multiple} tabindex="-1" aria-hidden="true"
         onchange={(e) => { chosen = [...e.target.files].map((f) => f.name).join(', '); onpick?.(e.target.files[0]) }} />
</span>

<style>
  .file-pick { position: relative; display: inline-flex; align-items: center; gap: .5rem; min-width: 0; }
  .file-pick .muted { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  input { position: absolute; left: 0; bottom: 0; width: 1px; height: 1px; opacity: 0; pointer-events: none; }
</style>
