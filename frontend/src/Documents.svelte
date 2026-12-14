<script>
  // document types the inventory objects may need, and their templates
  import { api, json } from './api.svelte.js'
  import FilePick from './ui/FilePick.svelte'

  let types = $state([])
  let adding = $state(false)
  let editing = $state(0)
  let draft = $state({ name: '', description: '' })
  let busy = $state(0)

  async function load() { types = await api('/doc-types') }

  async function create(e) {
    e.preventDefault()
    const t = await api('/doc-types', json('POST', { name: e.target.name.value, description: e.target.description.value }))
    const file = e.target.template.files[0]
    if (file) await uploadFile(t.id, file)
    adding = false
    await load()
  }
  async function save(t) {
    await api(`/doc-types/${t.id}`, json('PUT', draft))
    editing = 0
    await load()
  }
  async function remove(t) {
    if (!confirm(`Eliminare il documento "${t.name}"${t.uses ? ` (richiesto da ${t.uses} oggetti)` : ''}?`)) return
    await api(`/doc-types/${t.id}`, { method: 'DELETE' })
    await load()
  }
  async function uploadFile(id, file) {
    const fd = new FormData()
    fd.append('file', file)
    busy = id
    try { await api(`/doc-types/${id}/template`, { method: 'POST', body: fd }) } finally { busy = 0 }
  }
  async function upload(t, input) {
    if (!input.files[0]) return
    try { await uploadFile(t.id, input.files[0]); await load() } finally { input.value = '' }
  }
  async function removeTemplate(t) {
    if (!confirm(`Eliminare il template "${t.template_name}"?`)) return
    await api(`/doc-types/${t.id}/template`, { method: 'DELETE' })
    await load()
  }

  load()
</script>

<div class="crumbs">Amministrazione</div>
<div class="page-head">
  <h1>Documenti</h1>
  <span class="spacer"></span>
  <button class="primary" onclick={() => (adding = !adding)}>{adding ? 'Annulla' : '+ Nuovo documento'}</button>
</div>
<p class="muted">I documenti che un oggetto può richiedere (manuale, dichiarazione CE, analisi dei rischi…) con il loro template.
  Nella scheda di ogni oggetto si scelgono quelli richiesti e si caricano i file compilati.</p>

{#if adding}
  <form class="card docform" onsubmit={create}>
    <label>Nome <input name="name" required placeholder="es. Dichiarazione CE" /></label>
    <label>Template (facoltativo) <FilePick name="template" /></label>
    <label class="full">Descrizione <input name="description" /></label>
    <div class="full"><button class="primary">Crea</button></div>
  </form>
{/if}

<div class="table-wrap">
<table>
  <thead><tr><th>Documento</th><th>Template</th><th class="num">Oggetti</th><th></th></tr></thead>
  <tbody>
  {#each types as t (t.id)}
    <tr>
      <td>
        {#if editing === t.id}
          <input bind:value={draft.name} aria-label="Nome" />
          <input bind:value={draft.description} placeholder="Descrizione" aria-label="Descrizione" class="wide" />
        {:else}
          <b>{t.name}</b>{#if t.description}<div class="muted clip">{t.description}</div>{/if}
        {/if}
      </td>
      <td>
        {#if t.template_name}<a href={`/api/doc-types/${t.id}/template`}>{t.template_name}</a>{:else}<span class="muted">nessun template</span>{/if}
        <label class="button small">{busy === t.id ? 'Caricamento…' : t.template_name ? 'Sostituisci' : 'Carica'}
          <input type="file" hidden disabled={!!busy} onchange={(e) => upload(t, e.target)} />
        </label>
        {#if t.template_name}<button class="small link danger" onclick={() => removeTemplate(t)}>Elimina template</button>{/if}
      </td>
      <td class="num">{t.uses}</td>
      <td class="actions">
        {#if editing === t.id}
          <button class="small primary" onclick={() => save(t)}>Salva</button>
          <button class="small" onclick={() => (editing = 0)}>Annulla</button>
        {:else}
          <button class="small" onclick={() => { draft = { name: t.name, description: t.description }; editing = t.id }}>Modifica</button>
          <button class="small link danger" onclick={() => remove(t)}>Elimina</button>
        {/if}
      </td>
    </tr>
  {:else}
    <tr><td colspan="4" class="muted">Nessun documento definito.</td></tr>
  {/each}
  </tbody>
</table>
</div>

<style>
  .docform { display: grid; grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr)); gap: .6rem 1rem; }
  .docform label { display: flex; flex-direction: column; gap: .2rem; font-size: .85rem; color: var(--muted); }
  .docform .full { grid-column: 1 / -1; }
  .actions { white-space: nowrap; text-align: right; }
  label.button { cursor: pointer; margin-left: .4rem; }
</style>
