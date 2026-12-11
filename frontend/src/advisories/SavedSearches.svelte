<script>
  import { PRESETS } from './filters.js'

  let { onapply } = $props()
  let saved = $state(JSON.parse(localStorage.advSearches ?? '[]'))

  const store = (list) => { saved = list; localStorage.advSearches = JSON.stringify(list) }
  // called by the page ("★ Salva ricerca") with the filters that differ from the defaults
  export function save(f) {
    const name = prompt('Nome della ricerca', '')?.trim()
    if (name) store([...saved.filter((s) => s.name !== name), { name, f }])
  }
</script>

<div class="row chips">
  <strong>Ricerche</strong>
  {#each PRESETS as p}<button onclick={() => onapply(p.f)}>{p.name}</button>{/each}
  {#each saved as s (s.name)}
    <span class="saved"><button class="mine" onclick={() => onapply(s.f)} title="Ricerca salvata">★ {s.name}</button><button
      class="x" onclick={() => store(saved.filter((x) => x.name !== s.name))} title="Elimina ricerca salvata" aria-label={`Elimina ${s.name}`}>×</button></span>
  {/each}
</div>

<style>
  .saved { display: inline-flex; }
  .saved .mine { border-radius: 14px 0 0 14px; border-right: 0; }
  .saved .x { border-radius: 0 14px 14px 0; padding: .15rem .45rem; }
</style>
