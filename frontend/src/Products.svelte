<script>
  import { api, json } from './api.svelte.js'

  let products = $state([])
  let form = $state({ name: '', vendor: '', description: '' })

  async function load() { products = await api('/products') }

  async function create(e) {
    e.preventDefault()
    await api('/products', json('POST', form))
    form = { name: '', vendor: '', description: '' }
    load()
  }

  async function importRelease(e, pid) {
    e.preventDefault()
    await api(`/products/${pid}/releases`, { method: 'POST', body: new FormData(e.target) })
    e.target.reset()
    load()
  }

  load()
</script>

<h1>Prodotti</h1>
<form onsubmit={create} class="row">
  <input placeholder="Nome prodotto / macchina" bind:value={form.name} required />
  <input placeholder="Produttore" bind:value={form.vendor} />
  <input placeholder="Descrizione" bind:value={form.description} />
  <button>Aggiungi</button>
</form>

{#each products as p (p.id)}
  <section class="card">
    <h2>{p.name} <small class="muted">{p.vendor}</small></h2>
    {#if p.description}<p>{p.description}</p>{/if}
    <ul>
      {#each p.releases as r (r.id)}
        <li><a href={`#/release/${r.id}`}>v{r.version}</a>
          <span class="muted">{r.sbom_format} · scansione: {r.scan_status}</span></li>
      {/each}
    </ul>
    <form onsubmit={(e) => importRelease(e, p.id)} class="row">
      <input name="version" placeholder="Versione" required />
      <input name="file" type="file" accept=".json" required aria-label="SBOM CycloneDX o SPDX JSON" />
      <button>Importa SBOM</button>
    </form>
  </section>
{:else}
  <p>Nessun prodotto. Creane uno e importa una SBOM CycloneDX/SPDX (anche da proneta2cdx.py).</p>
{/each}
