<script>
  // says that the remedies below are machine translated, and switches to the originals
  import { it, toggle } from '../translate.svelte.js'
</script>

<p class="muted" role="status">
  {#if it.failed}{it.failed}
  {:else if !it.on}Testi originali del produttore.
  {:else if it.busy}Traduzione in corso…
  {:else}<span title="Tradotti sul server dell'app, senza inviare dati all'esterno. Le frasi in cui versioni, codici o senso non risultano sicuri restano in lingua originale.">Rimedi tradotti automaticamente: prima di intervenire controlla l'originale.</span>{/if}
  <button class="link" onclick={toggle}>{it.on ? 'Mostra originale' : 'Traduci in italiano'}</button>
</p>
