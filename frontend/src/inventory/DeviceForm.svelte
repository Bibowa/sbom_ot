<script>
  // create / edit a device of the catalog
  import { api } from '../api.svelte.js'
  let { value = {}, onsave, label } = $props()
  // svelte-ignore state_referenced_locally
  let f = $state({ name: '', uid: '', vendor: '', model: '', cpe: '', category: '', description: '', ...value })
  const submit = (e) => {
    e.preventDefault()
    const { name, uid, vendor, model, cpe, category, description } = $state.snapshot(f)
    onsave({ name, uid, vendor, model, cpe: cpe.trim(), category, description })
  }
  // CPE candidates from the sources; the base (without version) is kept: the link to the objects is the order number
  let suggestions = $state(null)
  async function suggest() {
    suggestions = await api(`/cpe-suggestions?${new URLSearchParams({ name: f.name, vendor: f.vendor, model: f.model })}`)
  }
</script>

<form class="card objform" onsubmit={submit}>
  <label>Nome <input bind:value={f.name} required placeholder="es. SIMATIC S7-1200 CPU 1214C" /></label>
  <label>Identificativo univoco <input bind:value={f.uid} placeholder="vuoto = codice d'ordine, o PRODUTTORE-NOME" /></label>
  <label>Produttore <input bind:value={f.vendor} placeholder="es. Siemens" /></label>
  <label>Codice d'ordine <input bind:value={f.model} placeholder="es. 6ES7214-1AG40-0XB0" /></label>
  <label>Categoria <input bind:value={f.category} placeholder="es. PLC, HMI, switch" list="device-categories" /></label>
  <datalist id="device-categories"><option>PLC</option><option>HMI</option><option>Switch</option><option>Router / firewall</option><option>Drive</option><option>I/O remoto</option><option>PC industriale</option></datalist>
  <div class="full">
    <label>CPE (senza versione) <input bind:value={f.cpe} placeholder="cpe:2.3:h:siemens:simatic_s7-1200_cpu_1214c:-" /></label>
    <button type="button" class="link" onclick={suggest} disabled={!f.name}>suggerisci</button>
    {#if suggestions}
      <ul>
        {#each suggestions as x}
          <li>{#if x.cpe}<button type="button" class="link" onclick={() => { f.cpe = x.cpe; suggestions = null }}>{x.cpe}</button>{/if}
            <span class="muted">[{x.source}] {x.info}</span></li>
        {:else}<li>Nessun candidato: inserisci la CPE a mano.</li>{/each}
      </ul>
    {/if}
  </div>
  <label class="full">Descrizione <textarea bind:value={f.description} rows="3"></textarea></label>
  <div class="full"><button class="primary">{label}</button></div>
</form>

<style>
  .objform { display: grid; grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr)); gap: .6rem 1rem; }
  .objform label { display: flex; flex-direction: column; gap: .2rem; font-size: .85rem; color: var(--muted); }
  .objform .full { grid-column: 1 / -1; }
  .objform textarea { resize: vertical; }
</style>
