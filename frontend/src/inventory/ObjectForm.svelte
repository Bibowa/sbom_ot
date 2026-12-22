<script>
  // create / edit an inventory object; with `sbom` it also asks for the first SBOM revision
  import { api } from '../api.svelte.js'
  import FilePick from '../ui/FilePick.svelte'
  let { value = {}, onsave, label, sbom = false } = $props()
  // svelte-ignore state_referenced_locally
  let f = $state({ name: '', kind: 'macchina', order_ref: '', description: '', notes: '', vendor: '', customer_id: null, ...value,
    documents: (value.documents ?? []).map((d) => d.doc_type_id) })
  let types = $state([])
  let customers = $state([])
  api('/customers').then((c) => (customers = c))
  api('/doc-types').then((t) => (types = t))
  const submit = (e) => { e.preventDefault(); onsave($state.snapshot(f), e.target) }
</script>

<form class="card objform" onsubmit={submit}>
  <label>Nome <input bind:value={f.name} required placeholder="es. Linea imbottigliamento 2" /></label>
  <label>Tipo <select bind:value={f.kind}>
    <option value="macchina">Macchina</option><option value="impianto">Impianto</option><option value="software">Software</option>
  </select></label>
  <label>Riferimento commessa <input bind:value={f.order_ref} placeholder="es. C-2026-014" /></label>
  <label>Cliente <select bind:value={f.customer_id}>
    <option value={null}>— nessuno —</option>
    {#each customers as c (c.id)}<option value={c.id}>{c.name}</option>{/each}
  </select></label>
  <label class="full">Descrizione <input bind:value={f.description} /></label>
  <label class="full">Note <textarea bind:value={f.notes} rows="3"></textarea></label>
  <fieldset class="full">
    <legend>Documenti richiesti</legend>
    {#each types as t (t.id)}
      <label class="check" title={t.description}><input type="checkbox" value={t.id} bind:group={f.documents} /> {t.name}</label>
    {:else}
      <span class="muted">Nessun tipo di documento: definiscili nella pagina <a href="#/documents">Documenti</a>.</span>
    {/each}
  </fieldset>
  {#if sbom}
    <label>Revisione SBOM <input name="version" value="1.0" required /></label>
    <label class="full">File SBOM (CycloneDX o SPDX JSON, facoltativo) <FilePick name="file" accept=".json" /></label>
  {/if}
  <div class="full"><button class="primary">{label}</button></div>
</form>

<style>
  .objform { display: grid; grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr)); gap: .6rem 1rem; }
  .objform label { display: flex; flex-direction: column; gap: .2rem; font-size: .85rem; color: var(--muted); }
  .objform .full { grid-column: 1 / -1; }
  .objform textarea { resize: vertical; }
  .objform fieldset { border: 1px solid var(--line); border-radius: 4px; display: flex; flex-wrap: wrap; gap: .3rem 1.2rem; }
  .objform legend { font-size: .85rem; color: var(--muted); }
  .objform label.check { flex-direction: row; align-items: center; color: inherit; }
</style>
