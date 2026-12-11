<script>
  // add by hand a device or software that the imported SBOM misses; it is matched against the mirror at once
  import { api, json } from './api.svelte.js'

  let { rid } = $props()
  const TYPES = [['device', 'Dispositivo'], ['firmware', 'Firmware'], ['operating-system', 'Sistema operativo'],
    ['application', 'Applicazione'], ['library', 'Libreria'], ['framework', 'Framework'], ['container', 'Container'], ['file', 'File']]
  const EMPTY = { type: 'device', vendor: '', name: '', version: '', model: '', cpe: '', cpe_source: 'manual', purl: '', licenses: '' }

  let release = $state(null)
  let f = $state({ ...EMPTY })
  let suggestions = $state(null)
  let busy = $state(false)
  let added = $state([]) // added in this visit: [{id, name, version, new_findings}]

  api(`/releases/${rid}`).then((r) => (release = r))

  async function suggest() {
    suggestions = await api(`/cpe-suggestions?${new URLSearchParams({ name: f.name, vendor: f.vendor, version: f.version, model: f.model })}`)
  }
  const pick = (s) => { f.cpe = s.cpe_full; f.cpe_source = s.source; suggestions = null }

  async function submit(e) {
    e.preventDefault()
    const another = e.submitter?.value === 'another'
    busy = true
    try {
      const c = await api(`/releases/${rid}/components`, json('POST', f))
      if (!another) { location.hash = `#/component/${c.id}`; return }
      added = [c, ...added]
      f = { ...EMPTY, type: f.type, vendor: f.vendor } // same supplier and kind are the common case for a series
      suggestions = null
    } finally { busy = false }
  }
</script>

{#if release}
  <div class="crumbs"><a href="#/products">Oggetti</a> › <a href={`#/product/${release.product.id}/${release.id}`}>{release.product.name}</a> › rev. {release.version}</div>
  <div class="page-head"><h1>Aggiungi componente</h1></div>
  <p class="muted">Per i dispositivi o il software che la SBOM importata non contiene. Il componente entra nella revisione
    {release.version}, viene scansionato subito ed esce nell'export CycloneDX. Per abbinarlo agli advisory serve almeno
    uno tra codice d'ordine, CPE e PURL (in mancanza si prova con nome e versione).</p>

  <form class="card grid" onsubmit={submit}>
    <label>Tipo <select bind:value={f.type}>{#each TYPES as [v, t]}<option value={v}>{t}</option>{/each}</select></label>
    <label>Produttore <input bind:value={f.vendor} placeholder="es. Siemens" /></label>
    <label>Nome * <input bind:value={f.name} required placeholder="es. SCALANCE XC208" /></label>
    <label>Versione / firmware <input bind:value={f.version} placeholder="es. 4.5" /></label>
    <label>Codice d'ordine <input bind:value={f.model} placeholder="es. 6GK5208-0BA00-2AC2" /></label>
    <label>Licenze <input bind:value={f.licenses} placeholder="es. MIT" /></label>
    <label class="full">CPE
      <span class="row nomargin">
        <input bind:value={f.cpe} oninput={() => (f.cpe_source = 'manual')} class="wide" placeholder="cpe:2.3:o:vendor:product:version (senza versione prende quella sopra)" />
        <button type="button" class="link" onclick={suggest} disabled={!f.name.trim()}>suggerisci da nome e codice d'ordine</button>
      </span>
    </label>
    {#if suggestions}
      <ul class="full">
        {#each suggestions as s}
          <li>{#if s.cpe}<button type="button" class="link" onclick={() => pick(s)}>{s.cpe_full}</button>{/if}
            <span class="muted">[{s.source}] {s.info}</span></li>
        {:else}<li>Nessun candidato: inserisci la CPE a mano o lascia vuoto.</li>{/each}
      </ul>
    {/if}
    <label class="full">PURL <input bind:value={f.purl} class="wide" placeholder="pkg:pypi/nome@versione (software da registri di pacchetti)" /></label>
    <div class="full row nomargin">
      <button class="primary" value="open" disabled={busy}>{busy ? 'Salvataggio e scansione…' : 'Aggiungi e apri'}</button>
      <button value="another" disabled={busy}>Aggiungi e inseriscine un altro</button>
    </div>
  </form>

  {#if added.length}
    <h2>Aggiunti ora</h2>
    <ul>
      {#each added as c (c.id)}
        <li><a href={`#/component/${c.id}`}>{c.name} {c.version}</a>
          <span class="muted">· {c.new_findings ? `${c.new_findings} vulnerabilità trovate` : 'nessuna vulnerabilità trovata'}</span></li>
      {/each}
    </ul>
  {/if}
{/if}

<style>
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr)); gap: .6rem 1rem; }
  .grid label { display: flex; flex-direction: column; gap: .2rem; font-size: .85rem; color: var(--muted); }
  .grid .full { grid-column: 1 / -1; }
  .nomargin { margin: 0; }
  .grid .full input.wide { width: 100%; max-width: 46rem; flex: 1; }
</style>
