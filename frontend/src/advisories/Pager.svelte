<script>
  import { num } from '../api.svelte.js'

  let { page, pages, ongo } = $props()
</script>

<div class="row">
  <button disabled={page <= 1} onclick={() => ongo(1)} aria-label="Prima pagina">«</button>
  <button disabled={page <= 1} onclick={() => ongo(page - 1)} aria-label="Pagina precedente">←</button>
  <span>Pagina {num(page)} di {num(pages)}</span>
  <button disabled={page >= pages} onclick={() => ongo(page + 1)} aria-label="Pagina successiva">→</button>
  <button disabled={page >= pages} onclick={() => ongo(pages)} aria-label="Ultima pagina">»</button>
</div>
