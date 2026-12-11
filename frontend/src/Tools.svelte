<script>
  // PRONETA Online Topology export(s) -> CycloneDX SBOM. Several scans of the same plant are merged:
  // a device is its MAC address (names and IPs can repeat across separate networks), the same MAC in two scans is one device.
  import { api, num } from './api.svelte.js'

  let files = $state([])
  let project = $state('')
  let res = $state(null)
  let busy = $state(false)
  let over = $state(false)

  function add(list) {
    const fresh = [...list].filter((f) => /\.csv$/i.test(f.name) && !files.some((x) => x.name === f.name && x.size === f.size))
    files = [...files, ...fresh]
    res = null
  }
  async function analyze() {
    const fd = new FormData()
    for (const f of files) fd.append('files', f, f.name)
    fd.append('project', project)
    busy = true
    try { res = await api('/tools/proneta', { method: 'POST', body: fd }) } finally { busy = false }
  }
  const bomFile = () => new Blob([JSON.stringify(res.bom, null, 2)], { type: 'application/json' })
  function download() {
    const a = Object.assign(document.createElement('a'), { href: URL.createObjectURL(bomFile()), download: `${project || 'proneta'}.cdx.json` })
    a.click()
    URL.revokeObjectURL(a.href)
  }

  // import straight into an object: new revision, or added to an existing one (only devices not already there)
  let products = $state([])
  api('/products').then((p) => (products = p))
  let pid = $state('')
  let mode = $state('new')
  let version = $state('')
  let target = $state('')
  let done = $state(null)
  let product = $derived(products.find((p) => p.id === +pid))
  async function importInto() {
    const fd = new FormData()
    fd.append('file', bomFile(), 'proneta.cdx.json')
    fd.append('version', mode === 'new' ? version : target)
    if (mode === 'merge') fd.append('merge', 'true')
    busy = true
    try {
      const r = await api(`/products/${pid}/releases`, { method: 'POST', body: fd })
      await api(`/releases/${r.id}/scan`, { method: 'POST' })
      done = { ...r, product: product.name }
    } finally { busy = false }
  }

  let multi = $derived(res?.devices.filter((d) => d.scans.length > 1).length ?? 0)
</script>

<div class="crumbs">Strumenti › PRONETA → SBOM</div>
<div class="page-head"><h1>PRONETA → SBOM</h1></div>
<p class="muted">Converte l'export <i>Online Topology</i> di Siemens PRONETA (CSV) in una SBOM CycloneDX.
  Se l'impianto è stato scansionato in più parti, carica tutti gli export insieme: i dispositivi sono distinti per
  <b>indirizzo MAC</b>, quindi lo stesso dispositivo visto da due scansioni diventa uno solo, mentre due dispositivi
  con lo stesso nome o IP in reti diverse restano distinti.</p>

<section class="card">
  <div class="drop" class:over role="region" aria-label="Export PRONETA"
       ondragover={(e) => { e.preventDefault(); over = true }} ondragleave={() => (over = false)}
       ondrop={(e) => { e.preventDefault(); over = false; add(e.dataTransfer.files) }}>
    <label class="button small">Aggiungi export CSV…
      <input type="file" accept=".csv" multiple hidden onchange={(e) => { add(e.target.files); e.target.value = '' }} /></label>
    <span class="muted">oppure trascinali qui, anche uno alla volta</span>
  </div>
  {#if files.length}
    <ul class="files">
      {#each files as f, i (f.name + f.size)}
        <li>{f.name} <span class="muted">{num(Math.ceil(f.size / 1024))} kB</span>
          <button class="small link danger" onclick={() => { files = files.filter((_, j) => j !== i); res = null }}>rimuovi</button></li>
      {/each}
    </ul>
  {/if}
  <div class="row">
    <label>Nome progetto <input bind:value={project} placeholder="es. Linea 88" /></label>
    <button class="primary" onclick={analyze} disabled={busy || !files.length}>{busy && !res ? 'Analisi…' : `Analizza ${files.length > 1 ? `e unisci ${files.length} scansioni` : ''}`}</button>
  </div>
</section>

{#if res}
  <div class="tiles">
    <div class="stat"><b>{num(res.devices.length)}</b><span>Dispositivi</span></div>
    <div class="stat"><b>{num(files.length)}</b><span>Scansioni</span></div>
    <div class="stat" title="Stesso MAC trovato in più export: unito in un solo dispositivo"><b>{num(multi)}</b><span>In più scansioni</span></div>
    <div class="stat"><b>{num(res.devices.reduce((a, d) => a + d.modules, 0))}</b><span>Moduli letti</span></div>
  </div>

  {#if res.issues.length}
    <h2>Da controllare ({res.issues.length})</h2>
    <ul class="issues">
      {#each res.issues as x}
        <li><span class="pill" class:queue={x.level === 'warn'}>{x.level === 'warn' ? 'attenzione' : 'info'}</span> <b>{x.device}</b>: {x.text}</li>
      {/each}
    </ul>
  {/if}

  <h2>Dispositivi</h2>
  <div class="table-wrap">
  <table>
    <thead><tr><th>Stazione</th><th>IP</th><th>MAC</th><th>Tipo</th><th>Produttore</th><th>Codice d'ordine</th><th>Firmware</th><th class="num">Moduli</th><th>Scansioni</th></tr></thead>
    <tbody>
    {#each res.devices as d (d.mac + d.name + d.ip)}
      <tr><td><b>{d.name || '—'}</b></td><td>{d.ip}</td><td><code>{d.mac || '—'}</code></td><td>{d.type}</td><td>{d.vendor}</td>
        <td>{d.order}</td><td>{d.fw}</td><td class="num">{d.modules || ''}</td>
        <td>{#each d.scans as s}<span class="pill" class:run={d.scans.length > 1}>{s}</span> {/each}</td></tr>
    {/each}
    </tbody>
  </table>
  </div>

  <div class="grid2">
    <section class="card">
      <strong>Scarica</strong>
      <p class="muted">SBOM CycloneDX 1.5 con un componente <i>device</i> per dispositivo (bom-ref <code>pn-&lt;MAC&gt;</code>),
        firmware e moduli annidati.</p>
      <button onclick={download}>Scarica SBOM</button>
    </section>
    <section class="card">
      <strong>Importa in un oggetto</strong>
      <div class="form">
        <label>Oggetto <select bind:value={pid}><option value="">— scegli —</option>
          {#each products as p (p.id)}<option value={String(p.id)}>{p.name}</option>{/each}</select></label>
        {#if product}
          <label class="check"><input type="radio" bind:group={mode} value="new" /> nuova revisione</label>
          {#if mode === 'new'}<input bind:value={version} placeholder="es. 2026-12" aria-label="Revisione" />{/if}
          {#if product.releases.length}
            <label class="check" title="I dispositivi già presenti (stesso MAC) non vengono duplicati">
              <input type="radio" bind:group={mode} value="merge" /> aggiungi a una revisione esistente</label>
            {#if mode === 'merge'}<select bind:value={target} aria-label="Revisione esistente"><option value="">— revisione —</option>
              {#each product.releases as r (r.id)}<option>{r.version}</option>{/each}</select>{/if}
          {/if}
          <div><button class="primary" onclick={importInto} disabled={busy || (mode === 'new' ? !version.trim() : !target)}>Importa e scansiona</button></div>
        {/if}
      </div>
      {#if done}
        <p>Importati in <a href={`#/product/${done.product_id}/${done.id}`}>{done.product} rev. {done.version}</a>:
          {done.added} componenti aggiunti{#if done.skipped}, {done.skipped} già presenti{/if}.
          {#if done.devices?.new || done.devices?.review}<a href="#/devices/review">Rivedi i dispositivi</a>{/if}</p>
      {/if}
    </section>
  </div>
{/if}

<style>
  .drop { display: flex; gap: 1rem; align-items: center; padding: 1rem; border: 2px dashed var(--line-2); border-radius: 4px; background: var(--bg); }
  .drop.over { border-color: var(--accent); background: var(--accent-bg); }
  .files { margin: .6rem 0; padding-left: 1.2rem; }
  .row label, .form label { display: flex; flex-direction: column; gap: .15rem; font-size: .8rem; color: var(--muted); }
  .form { display: flex; flex-direction: column; gap: .5rem; margin-top: .5rem; max-width: 24rem; }
  .form label.check { flex-direction: row; align-items: center; gap: .35rem; font-size: .9rem; color: inherit; }
  .issues { padding-left: 1.2rem; }
  .issues li { margin: .2rem 0; }
  label.button { cursor: pointer; }
</style>
