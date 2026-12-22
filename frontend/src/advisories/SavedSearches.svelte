<script>
  import Dropdown from '../ui/Dropdown.svelte'
  import { EMPTY, PRESETS, changed } from './filters.js'

  let { active, onapply } = $props()
  let saved = $state(JSON.parse(localStorage.advSearches ?? '[]'))

  const store = (list) => { saved = list; localStorage.advSearches = JSON.stringify(list) }
  // called by the page ("★ Salva ricerca") with the filters that differ from the defaults
  export function save(f) {
    const name = prompt('Nome della ricerca', '')?.trim()
    if (name) store([...saved.filter((s) => s.name !== name), { name, f }])
  }
  const isOn = (x) => JSON.stringify(changed({ ...EMPTY, ...x })) === JSON.stringify(active)
  function pick(e, x) {
    e.currentTarget.closest('details').open = false
    onapply(x)
  }
  let current = $derived([...PRESETS, ...saved].find((s) => isOn(s.f))?.name)
</script>

<Dropdown label="★ Ricerche" value={current}>
  {#each PRESETS as p}<button class="opt" class:on={isOn(p.f)} onclick={(e) => pick(e, p.f)}>{p.name}</button>{/each}
  {#if saved.length}<div class="opt-head">Salvate in questo browser</div>{/if}
  {#each saved as s (s.name)}
    <div class="saved"><button class="opt" class:on={isOn(s.f)} onclick={(e) => pick(e, s.f)}>{s.name}</button>
      <button class="link" onclick={(e) => { e.stopPropagation(); store(saved.filter((x) => x.name !== s.name)) }}
        title="Elimina ricerca salvata" aria-label={`Elimina ${s.name}`}>×</button></div>
  {/each}
</Dropdown>

<style>
  .saved { display: flex; align-items: center; }
</style>
