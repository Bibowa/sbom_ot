<script>
  // documents an object needs: download the template, upload the filled-in file, download it again
  import { api, when } from '../api.svelte.js'
  let { pid, documents = $bindable([]) } = $props()
  let busy = $state(0)

  async function upload(d, input) {
    if (!input.files[0]) return
    const fd = new FormData()
    fd.append('file', input.files[0])
    busy = d.doc_type_id
    try { Object.assign(d, await api(`/products/${pid}/documents/${d.doc_type_id}`, { method: 'POST', body: fd })) }
    finally { busy = 0; input.value = '' }
  }
  async function removeFile(d) {
    if (!confirm(`Eliminare il file "${d.file_name}"?`)) return
    await api(`/products/${pid}/documents/${d.doc_type_id}/file`, { method: 'DELETE' })
    d.file_name = ''; d.uploaded_at = null
  }
  let done = $derived(documents.filter((d) => d.file_name).length)
</script>

<section class="card">
  <div class="row">
    <strong>Documenti</strong>
    {#if documents.length}
      <span class="pill" class:ok={done === documents.length} class:queue={done < documents.length}>{done}/{documents.length} caricati</span>
    {:else}<span class="muted">nessun documento richiesto: selezionali con Modifica nella scheda Panoramica</span>{/if}
  </div>
  {#if documents.length}
    <div class="table-wrap">
    <table>
      <thead><tr><th>Documento</th><th>Template</th><th>File caricato</th><th></th></tr></thead>
      <tbody>
      {#each documents as d (d.doc_type_id)}
        <tr>
          <td><b>{d.name}</b>{#if d.description}<div class="muted clip">{d.description}</div>{/if}</td>
          <td>{#if d.template_name}<a href={`/api/doc-types/${d.doc_type_id}/template`}>{d.template_name}</a>{:else}<span class="muted">—</span>{/if}</td>
          <td>
            {#if d.file_name}
              <a href={`/api/products/${pid}/documents/${d.doc_type_id}`}>{d.file_name}</a> <span class="muted">· {when(d.uploaded_at)}</span>
            {:else}<span class="pill queue">mancante</span>{/if}
          </td>
          <td class="actions">
            <label class="button small">{busy === d.doc_type_id ? 'Caricamento…' : d.file_name ? 'Ricarica' : 'Carica'}
              <input type="file" hidden disabled={!!busy} onchange={(e) => upload(d, e.target)} />
            </label>
            {#if d.file_name}<button class="small link danger" onclick={() => removeFile(d)}>Elimina file</button>{/if}
          </td>
        </tr>
      {/each}
      </tbody>
    </table>
    </div>
  {/if}
</section>

<style>
  .actions { white-space: nowrap; text-align: right; }
  label.button { cursor: pointer; }
</style>
