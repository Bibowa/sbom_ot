<script>
  import Tag from './ui/Tag.svelte'
  // device catalog: PLC, HMI, switch… with photo, vendor and order number; tab "review": matching decisions
  import { api, json } from './api.svelte.js'
  import DeviceForm from './inventory/DeviceForm.svelte'
  import DeviceReview from './inventory/DeviceReview.svelte'

  let { tab = '' } = $props()
  let toReview = $state(null)
  api('/device-review').then((r) => (toReview = r.length))

  let devices = $state([])
  let adding = $state(false)
  let filter = $state('')

  async function load() { devices = await api('/devices') }
  async function create(data) {
    const d = await api('/devices', json('POST', data))
    location.hash = `#/device/${d.id}`
  }

  let category = $state('')
  let vendor = $state('')
  // options from the catalog itself; vendors grouped ignoring case (WAGO = Wago)
  const distinct = (key) => [...new Map(devices.filter((d) => d[key].trim())
    .map((d) => [d[key].trim().toLowerCase(), d[key].trim()])).values()].sort((a, b) => a.localeCompare(b))
  let categories = $derived(distinct('category'))
  let vendors = $derived(distinct('vendor'))
  const same = (a, b) => !b || a.trim().toLowerCase() === b.toLowerCase()
  let shown = $derived(devices.filter((d) => same(d.category, category) && same(d.vendor, vendor) &&
    `${d.name} ${d.uid} ${d.vendor} ${d.model} ${d.category} ${d.description}`.toLowerCase().includes(filter.toLowerCase())))

  load()
</script>

<div class="page-head">
  <h1>Dispositivi</h1>
  <span class="spacer"></span>
  <button class="primary" onclick={() => (adding = !adding)}>{adding ? 'Annulla' : '+ Nuovo dispositivo'}</button>
</div>
<div class="tabs" role="tablist">
  <a role="tab" href="#/devices" class:on={tab !== 'review'} aria-selected={tab !== 'review'}>Catalogo ({devices.length})</a>
  <a role="tab" href="#/devices/review" class:on={tab === 'review'} aria-selected={tab === 'review'}>
    Da rivedere{#if toReview != null} ({toReview}){/if}</a>
</div>

{#if tab === 'review'}
  <DeviceReview onchange={(n) => { toReview = n; load() }} />
{:else}
<p class="muted">Catalogo dei dispositivi con foto. Ogni dispositivo ha un identificativo univoco, anche senza codice d'ordine:
  il motore lo ritrova nelle SBOM caricate per codice o identificativo, poi per nome.</p>

{#if adding}<DeviceForm onsave={create} label="Crea" />{/if}

<div class="row">
  <input placeholder="Cerca per nome, identificativo, produttore, codice…" bind:value={filter} class="wide" />
  <select bind:value={category} aria-label="Categoria">
    <option value="">Tutte le categorie</option>
    {#each categories as c}<option value={c}>{c}</option>{/each}
  </select>
  <select bind:value={vendor} aria-label="Produttore">
    <option value="">Tutti i produttori</option>
    {#each vendors as v}<option value={v}>{v}</option>{/each}
  </select>
  {#if filter || category || vendor}
    <span class="muted">{shown.length} di {devices.length}</span>
    <button class="small link" onclick={() => { filter = ''; category = ''; vendor = '' }}>Azzera filtri</button>
  {/if}
</div>
<div class="cards">
  {#each shown as d (d.id)}
    <a class="card device" href={`#/device/${d.id}`}>
      <div class="ph">
        {#if d.photo_type}<img src={`/api/devices/${d.id}/photo?v=${d.photo_at}`} alt={d.name} loading="lazy" />
        {:else}<span class="muted">nessuna foto</span>{/if}
      </div>
      <b>{d.name}</b>
      <span class="muted">{[d.vendor, d.model].filter(Boolean).join(' · ') || '—'}</span>
      <code class="uid">{d.uid}</code>
      <Tag value={d.category} />
    </a>
  {:else}
    <p class="muted">{devices.length ? 'Nessun dispositivo corrisponde alla ricerca.' : 'Nessun dispositivo: aggiungine uno.'}</p>
  {/each}
</div>
{/if}

<style>
  .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(13rem, 1fr)); gap: .9rem; margin: .8rem 0; }
  .device { display: flex; flex-direction: column; gap: .25rem; margin: 0; text-decoration: none; color: inherit; }
  .device:hover { border-color: var(--accent); }
  .device :global(.tag), .device .uid { align-self: flex-start; }
  .tabs a { padding: .45rem .9rem; border-bottom: 2px solid transparent; text-decoration: none; color: var(--ink); }
  .tabs a.on { border-bottom-color: var(--accent); color: var(--accent); font-weight: 600; }
  .ph { height: 9rem; display: flex; align-items: center; justify-content: center; background: var(--bg); border-radius: 4px; margin-bottom: .3rem; }
  .ph img { max-width: 100%; max-height: 100%; object-fit: contain; }
</style>
