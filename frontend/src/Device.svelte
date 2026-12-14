<script>
  import Tag from './ui/Tag.svelte'
  // one device of the catalog: read-only view; "Modifica" makes details and photo editable, "Salva" saves both
  import { api, json, imageWords, imageSearchUrl } from './api.svelte.js'
  import DeviceForm from './inventory/DeviceForm.svelte'
  import { cutoutWhite } from './ui/cutout.js'

  let { id, edit: startEdit = false } = $props()
  let d = $state(null)
  let editing = $state(false)
  let busy = $state(false)
  let over = $state(false)
  // photo changes are staged until "Salva": a new file, or the removal of the current one
  let photo = $state(null)
  let dropPhoto = $state(false)
  let other = $state(null)  // the alternative to `photo`: the file as given or its cutout
  let isCut = $state(false)
  let preview = $derived(photo ? URL.createObjectURL(photo) : null)
  $effect(() => () => preview && URL.revokeObjectURL(preview))

  async function load() { d = await api(`/devices/${id}`) }
  function edit(on) { editing = on; photo = other = null; dropPhoto = false }
  async function save(data) {
    busy = true
    try {
      await api(`/devices/${id}`, json('PUT', data))
      if (photo) {
        const fd = new FormData()
        fd.append('file', photo, photo.name || 'foto')
        await api(`/devices/${id}/photo`, { method: 'POST', body: fd })
      } else if (dropPhoto && d.photo_type) {
        await api(`/devices/${id}/photo`, { method: 'DELETE' })
      }
      edit(false)
      await load()
    } finally { busy = false }
  }
  async function remove() {
    if (!confirm(`Eliminare il dispositivo "${d.name}"?`)) return
    await api(`/devices/${id}`, { method: 'DELETE' })
    location.hash = '#/devices'
  }
  // a new photo loses its white background (transparent PNG); "Mantieni sfondo" goes back to the file as given
  async function pick(file) {
    if (!file?.type.startsWith('image/')) return
    dropPhoto = false
    const cut = await cutoutWhite(file).catch(() => file)
    photo = cut
    other = cut === file ? null : file
    isCut = !!other
  }
  // in edit mode an image copied from the browser (right click > Copy image) and pasted here becomes the photo
  function paste(e) {
    if (!editing || ['INPUT', 'TEXTAREA'].includes(e.target.tagName)) return
    const file = [...(e.clipboardData?.files ?? [])].find((f) => f.type.startsWith('image/'))
    if (file) { e.preventDefault(); pick(file) }
  }
  function drop(e) { e.preventDefault(); over = false; if (editing) pick(e.dataTransfer.files[0]) }

  let shown = $derived(preview ?? (d?.photo_type && !dropPhoto ? `/api/devices/${id}/photo?v=${d.photo_at}` : null))

  load()
  // #/device/<id>/edit (from the review) opens in edit mode; the hash goes back to the plain page so a reload shows the view
  // svelte-ignore state_referenced_locally
  if (startEdit) { editing = true; history.replaceState(null, '', `#/device/${id}`) }
</script>

<svelte:window onpaste={paste} />

{#if d}
  <div class="crumbs"><a href="#/devices">Dispositivi</a> › {d.name}</div>
  <div class="page-head">
    <h1>{d.name}</h1><Tag value={d.category} />
    <span class="spacer"></span>
    {#if editing}<button class="small" onclick={() => edit(false)} disabled={busy}>Annulla</button>
    {:else}<button class="small" onclick={() => edit(true)}>Modifica</button>
      <button class="small link danger" onclick={remove}>Elimina</button>{/if}
  </div>

  <div class="layout">
    <section class="card photo">
      {#if editing}
        <div class="drop" class:over role="region" aria-label="Foto del dispositivo"
             ondragover={(e) => { e.preventDefault(); over = true }} ondragleave={() => (over = false)} ondrop={drop}>
          {#if shown}<img src={shown} alt={d.name} />
          {:else}<span class="muted">Trascina qui un'immagine, oppure copiala dal browser e premi Ctrl+V</span>{/if}
        </div>
        <div class="row">
          <label class="button small">{shown ? 'Cambia foto' : 'Carica foto'}
            <input type="file" accept="image/jpeg,image/png,image/webp,image/gif" hidden onchange={(e) => { pick(e.target.files[0]); e.target.value = '' }} />
          </label>
          {#if imageWords(d)}
            <a class="button small" href={imageSearchUrl(d)} target="_blank" rel="noopener noreferrer"
               title={`Cerca su Google Immagini: ${imageWords(d)}`}>Cerca immagini ↗</a>
          {/if}
          {#if other}<button class="small" onclick={() => { [photo, other] = [other, photo]; isCut = !isCut }}
            title="Lo sfondo bianco viene reso trasparente al caricamento">{isCut ? 'Mantieni sfondo' : 'Scontorna'}</button>{/if}
          {#if shown}<button class="small link danger" onclick={() => { photo = other = null; dropPhoto = true }}>Rimuovi foto</button>{/if}
        </div>
        {#if photo || dropPhoto}<p class="muted">Modifica della foto non ancora salvata.</p>{/if}
        {#if imageWords(d)}<p class="muted">Ricerca: <b>{imageWords(d)}</b> ({d.cpe ? 'dalla CPE' : 'senza CPE: produttore, nome e codice'}).
          Copia l'immagine scelta e premi Ctrl+V qui.</p>{/if}
      {:else}
        <div class="drop view">
          {#if shown}<img src={shown} alt={d.name} />{:else}<span class="muted">Nessuna foto</span>{/if}
        </div>
      {/if}
    </section>

    <section>
      {#if editing}
        <DeviceForm value={d} onsave={save} label={busy ? 'Salvataggio…' : 'Salva'} />
      {:else}
        <div class="card">
          <dl>
            <dt>Identificativo</dt><dd><code>{d.uid}</code></dd>
            <dt>Produttore</dt><dd>{d.vendor || '—'}</dd>
            <dt>Codice d'ordine</dt><dd>{d.model || '—'}</dd>
            <dt>CPE</dt><dd>{#if d.cpe}<code>{d.cpe}</code>{:else}—{/if}</dd>
            <dt>Categoria</dt><dd>{d.category || '—'}</dd>
          </dl>
          {#if d.description}<p class="desc">{d.description}</p>{/if}
        </div>
      {/if}
    </section>
  </div>

  <h2>Presente in ({d.used_in.length})</h2>
  {#if d.used_in.length}
    <div class="table-wrap">
    <table>
      <thead><tr><th>Oggetto</th><th>Revisione</th><th>Componente nella SBOM</th><th>Abbinamento</th></tr></thead>
      <tbody>
      {#each d.used_in as u (u.component_id)}
        <tr><td><a href={`#/product/${u.product_id}`}>{u.product}</a></td>
          <td><a href={`#/product/${u.product_id}/${u.release_id}`}>{u.release}</a></td>
          <td><a href={`#/component/${u.component_id}`}>{u.component}</a>
            <div class="muted">{[u.vendor, u.model].filter(Boolean).join(' · ')}</div></td>
          <td><span class="pill">{u.device_status === 'manual' ? 'manuale' : 'automatico'}</span></td></tr>
      {/each}
      </tbody>
    </table>
    </div>
  {:else}
    <p class="muted">Nessun componente collegato. Il motore abbina i componenti delle SBOM per codice d'ordine o identificativo, poi per nome.</p>
  {/if}
{/if}

<style>
  .layout { display: grid; grid-template-columns: minmax(16rem, 26rem) 1fr; gap: 1rem; align-items: start; }
  @media (max-width: 900px) { .layout { grid-template-columns: 1fr; } }
  .photo { margin: 0; }
  .drop { height: 18rem; display: flex; align-items: center; justify-content: center; text-align: center; padding: 1rem;
    background: var(--bg); border: 2px dashed var(--line-2); border-radius: 4px; }
  .drop.view { border-style: solid; border-width: 1px; }
  .drop.over { border-color: var(--accent); background: var(--accent-bg); }
  .drop img { max-width: 100%; max-height: 100%; object-fit: contain; }
  .layout > section > .card:first-child { margin-top: 0; }
  .desc { white-space: pre-wrap; }
  label.button { cursor: pointer; }
</style>
