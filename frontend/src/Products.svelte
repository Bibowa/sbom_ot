<script>
  import Tag from './ui/Tag.svelte'
  // inventory: machines, plants and software, each defined by its SBOM (a set of devices and software)
  import { api, json, num, riskScore } from './api.svelte.js'
  import SeverityCounts from './inventory/SeverityCounts.svelte'
  import ObjectForm from './inventory/ObjectForm.svelte'

  let products = $state([])
  let adding = $state(false)
  let filter = $state('')
  let busy = $state(false)

  async function load() { products = await api('/products') }

  async function create(data, form) {
    busy = true
    try {
      const p = await api('/products', json('POST', data))
      const fd = new FormData(form)
      if (fd.get('file')?.size) {
        const r = await api(`/products/${p.id}/releases`, { method: 'POST', body: fd })
        await api(`/releases/${r.id}/scan`, { method: 'POST' })
      }
      location.hash = `#/product/${p.id}`
    } finally { busy = false }
  }

  let shown = $derived(products.filter((p) =>
    `${p.name} ${p.order_ref} ${p.customer} ${p.description} ${p.kind}`.toLowerCase().includes(filter.toLowerCase())))

  load()
</script>

<div class="page-head">
  <h1>Oggetti</h1>
  <span class="spacer"></span>
  <button class="primary" onclick={() => (adding = !adding)}>{adding ? 'Annulla' : '+ Nuovo oggetto'}</button>
</div>
<p class="muted">Macchine, impianti e software: ognuno è descritto dalla sua SBOM, l'insieme di dispositivi e software che lo compongono.</p>

{#if adding}
  <ObjectForm sbom onsave={create} label={busy ? 'Importazione e scansione…' : 'Crea'} />
{/if}

<input placeholder="Cerca per nome, commessa, cliente, descrizione…" bind:value={filter} class="wide" />
<div class="table-wrap">
<table>
  <thead><tr><th>Nome</th><th>Tipo</th><th>Commessa</th><th>Cliente</th><th>Revisione</th><th class="num">Componenti</th><th>Vulnerabilità aperte</th><th class="num">Rischio</th><th>Documenti</th><th>Ultima scansione</th></tr></thead>
  <tbody>
  {#each shown as p (p.id)}
    {@const r = p.releases[0]}
    <tr>
      <td><a href={`#/product/${p.id}`}><b>{p.name}</b></a>{#if p.description}<div class="muted clip">{p.description}</div>{/if}</td>
      <td><Tag value={p.kind} /></td>
      <td>{p.order_ref}</td>
      <td>{#if p.customer_id}<a href={`#/customer/${p.customer_id}`}>{p.customer}</a>{/if}</td>
      <td>{r?.version ?? '—'}{#if p.releases.length > 1}<span class="muted"> ({p.releases.length} rev.)</span>{/if}</td>
      <td class="num">{r?.components ?? ''}</td>
      <td>{#if r}<SeverityCounts open={r.open} resolved={r.resolved} />{:else}<span class="muted">nessuna SBOM</span>{/if}</td>
      <td class="num">{r ? num(riskScore(r.open)) : ''}</td>
      <td>{#if p.documents.required}<span class="pill" class:ok={p.documents.uploaded === p.documents.required} class:queue={p.documents.uploaded < p.documents.required}>{p.documents.uploaded}/{p.documents.required}</span>{:else}<span class="muted">—</span>{/if}</td>
      <td class="muted">{r?.scan_status ?? ''}</td>
    </tr>
  {:else}
    <tr><td colspan="10" class="muted">{products.length ? 'Nessun oggetto corrisponde alla ricerca.' : 'Nessun oggetto: creane uno e importa la sua SBOM CycloneDX/SPDX (anche da proneta2cdx.py).'}</td></tr>
  {/each}
  </tbody>
</table>
</div>
