<script>
  // device components the engine could not decide on: review (duplicates, similar names) and new (not in the catalog)
  import { api, json } from '../api.svelte.js'
  import DevicePicker from './DevicePicker.svelte'
  let { onchange } = $props()

  let items = $state(null)
  let pick = $state({}) // component id -> chosen device (top candidate by default)
  let busy = $state(false)
  let only = $state('')

  async function load() {
    items = await api('/device-review')
    for (const x of items) pick[x.component_id] ??= x.candidates[0] ?? null
    onchange?.(items.length)
  }
  async function act(fn) {
    busy = true
    try { await fn() } finally { busy = false; await load() }
  }
  const link = (x) => act(() => api(`/components/${x.component_id}/device`, json('PUT', { action: 'link', device_id: pick[x.component_id].id })))
  const ignore = (x) => act(() => api(`/components/${x.component_id}/device`, json('PUT', { action: 'ignore' })))
  // the new device opens in edit mode, to complete photo and category
  const create = (x) => act(async () => { location.hash = `#/device/${(await api(`/components/${x.component_id}/device`, { method: 'POST' })).id}/edit` })
  const createAll = () => act(async () => {
    const n = news.length
    if (!confirm(`Creare i dispositivi per ${n} componenti nuovi? Componenti con lo stesso nome diventano un solo dispositivo.`)) return
    await api('/device-review/create-new', { method: 'POST' })
  })
  const rerun = () => act(() => api('/device-review/rerun', { method: 'POST' }))

  let news = $derived((items ?? []).filter((x) => x.device_status === 'new'))
  let shown = $derived((items ?? []).filter((x) => !only || x.device_status === only))

  load()
</script>

<p class="muted">Al caricamento di una SBOM il motore abbina ogni componente di tipo <i>device</i> al catalogo:
  per codice d'ordine o identificativo, poi per nome. Qui restano i casi da decidere a mano:
  <b>da rivedere</b> (più dispositivi possibili o nome solo simile) e <b>nuovi</b> (nessun dispositivo nel catalogo).</p>

{#if items}
  <div class="row">
    <div class="chips">
      <button class:on={!only} onclick={() => (only = '')}>Tutti ({items.length})</button>
      <button class:on={only === 'review'} onclick={() => (only = 'review')}>Da rivedere ({items.length - news.length})</button>
      <button class:on={only === 'new'} onclick={() => (only = 'new')}>Nuovi ({news.length})</button>
    </div>
    <span class="spacer"></span>
    <button class="small" onclick={rerun} disabled={busy} title="Dopo modifiche al catalogo">Riesegui abbinamento</button>
    {#if news.length}<button class="small primary" onclick={createAll} disabled={busy}>Crea tutti i nuovi ({news.length})</button>{/if}
  </div>

  <div class="table-wrap">
  <table>
    <thead><tr><th>Componente nella SBOM</th><th>Oggetto</th><th>Stato</th><th>Dispositivo del catalogo</th><th></th></tr></thead>
    <tbody>
    {#each shown as x (x.component_id)}
      <tr>
        <td><a href={`#/component/${x.component_id}`}><b>{x.component}</b></a>
          <div class="muted">{[x.vendor, x.model && `codice ${x.model}`].filter(Boolean).join(' · ') || 'senza produttore né codice'}</div></td>
        <td><a href={`#/product/${x.product_id}/${x.release_id}`}>{x.product}</a> <span class="muted">rev. {x.release}</span></td>
        <td>{#if x.device_status === 'new'}<span class="pill run">nuovo</span>{:else}<span class="pill queue">da rivedere</span>{/if}</td>
        <td>
          {#if pick[x.component_id]}{@const d = pick[x.component_id]}<b>{d.name}</b> <code>{d.uid}</code>
            <div class="muted">{[d.vendor, d.reason].filter(Boolean).join(' · ')}</div>{:else}<span class="muted">—</span>{/if}
          <DevicePicker candidates={x.candidates} label={pick[x.component_id] ? 'Cambia…' : 'Scegli…'} disabled={busy}
                        onpick={(d) => (pick[x.component_id] = d)} />
        </td>
        <td class="nowrap">
          <button class="small" onclick={() => link(x)} disabled={busy || !pick[x.component_id]}>Collega</button>
          <button class="small" onclick={() => create(x)} disabled={busy} title="Nuovo dispositivo con nome, produttore, codice e CPE del componente">Crea nuovo</button>
          <button class="small link" onclick={() => ignore(x)} disabled={busy} title="Non è un dispositivo da tracciare">Ignora</button>
        </td>
      </tr>
    {:else}
      <tr><td colspan="5" class="muted">Niente da rivedere: tutti i dispositivi delle SBOM sono abbinati al catalogo.</td></tr>
    {/each}
    </tbody>
  </table>
  </div>
{/if}
