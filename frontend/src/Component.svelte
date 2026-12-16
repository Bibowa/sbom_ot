<script>
  // one component of an object's SBOM: identification (order number, CPE, PURL) and its vulnerabilities
  // read-only view; "Modifica" makes the fields editable, "Salva" sends the changes together
  import { api, json, OPEN } from './api.svelte.js'
  import SeverityCounts from './inventory/SeverityCounts.svelte'
  import FindingsTable from './inventory/FindingsTable.svelte'
  import DevicePicker from './inventory/DevicePicker.svelte'

  let { id } = $props()

  async function remove() {
    if (!confirm(`Eliminare ${c.name} ${c.version} dalla revisione ${c.release.version}, con il suo triage?`)) return
    await api(`/components/${id}`, { method: 'DELETE' })
    location.hash = `#/product/${c.product.id}/${c.release.id}`
  }
  let c = $state(null)
  let suggestions = $state(null)

  async function load() { c = await api(`/components/${id}`) }
  // every field is editable: without a CPE the version (and name, vendor) is what matches the advisories
  const FIELDS = ['name', 'type', 'vendor', 'version', 'tag', 'model', 'cpe', 'purl']
  let editing = $state(false)
  let busy = $state(false)
  let f = $state({})           // draft of the fields
  let picked = $state(null)    // CPE suggestion chosen: keeps its source
  let link = $state(null)      // staged device link: { action, device_id?, text }
  let changed = $state('')
  function edit(on) {
    editing = on
    f = Object.fromEntries(FIELDS.map((k) => [k, c[k]]))
    picked = link = suggestions = null
    if (on) changed = ''
  }
  // the server rescans the component after a change: reload to show the new matches
  async function save(e) {
    e.preventDefault()
    busy = true
    try {
      // only what changed: an unchanged CPE must not be sent, the server makes it follow the version
      const data = Object.fromEntries(FIELDS.filter((k) => f[k] !== c[k]).map((k) => [k, f[k]]))
      if ('cpe' in data && picked?.cpe_full === data.cpe) data.cpe_source = picked.source
      if (Object.keys(data).length) {
        const r = await api(`/components/${id}`, json('PUT', data))
        changed = r.new_findings || r.removed_findings
          ? `Riscansionato: ${r.new_findings} nuove vulnerabilità, ${r.removed_findings} non più corrispondenti rimosse (quelle già valutate restano).` : ''
      }
      if (link) await api(`/components/${id}/device`, json('PUT', { action: link.action, device_id: link.device_id }))
      await load()
      edit(false)
    } finally { busy = false }
  }
  const TYPES = ['device', 'firmware', 'operating-system', 'application', 'library', 'framework', 'container']

  // catalog device link: chosen by hand, ignored, or given back to the matching engine
  const STATUS = { auto: 'automatico', manual: 'manuale', review: 'da rivedere', new: 'nuovo, non nel catalogo', ignored: 'ignorato' }
  async function makeDevice() {
    const d = await api(`/components/${id}/device`, { method: 'POST' })
    location.hash = `#/device/${d.id}`
  }

  let open = $derived((c?.findings ?? []).filter((f) => OPEN.includes(f.status))
    .reduce((a, f) => ((a[f.advisory.severity || 'N.D.'] = (a[f.advisory.severity || 'N.D.'] ?? 0) + 1), a), {}))

  load()
</script>

{#if c}
  <div class="crumbs"><a href="#/products">Oggetti</a> › <a href={`#/product/${c.product.id}/${c.release.id}`}>{c.product.name}</a> › rev. {c.release.version} › {c.name}</div>
  <div class="page-head"><h1>{c.name} {c.version}</h1><span class="pill">{c.type}</span>
    <span class="spacer"></span>
    {#if editing}<button class="small" onclick={() => edit(false)} disabled={busy}>Annulla</button>
    {:else}
      <button class="small" onclick={() => edit(true)}>Modifica</button>
      {#if c.device_id}<a class="button small" href={`#/device/${c.device_id}`}>Vai al dispositivo</a>
      {:else}<button class="small" onclick={makeDevice} title="Aggiungi alla lista dispositivi con nome, produttore, codice d'ordine e CPE del componente">+ Crea dispositivo</button>{/if}
      <button class="small link danger" onclick={remove}>Elimina componente</button>
    {/if}</div>

  {#snippet cpeSource()}{#if c.cpe_source}<span class="muted" title={c.cpe_source.startsWith('auto') ? 'Assegnata automaticamente: verificala' : ''}>(origine: {c.cpe_source})</span>{/if}{/snippet}
  {#snippet device()}
    {#if c.device}<a href={`#/device/${c.device.id}`}>{c.device.name}</a> <code>{c.device.uid}</code>{:else}—{/if}
    {#if c.device_status}<span class="muted">({STATUS[c.device_status]})</span>{/if}
  {/snippet}

  {#if editing}
    <form class="card" onsubmit={save}>
      <dl>
        <dt>Nome</dt><dd><input bind:value={f.name} aria-label="Nome" required /></dd>
        <dt>Tipo</dt>
        <dd><select bind:value={f.type} aria-label="Tipo">
          {#each TYPES.includes(c.type) ? TYPES : [c.type, ...TYPES] as t}<option>{t}</option>{/each}</select></dd>
        <dt>Produttore</dt><dd><input bind:value={f.vendor} aria-label="Produttore" /></dd>
        <dt>Versione</dt>
        <dd><input bind:value={f.version} aria-label="Versione" placeholder="es. 4.2.0" />
          <div class="muted">{!f.cpe ? 'senza CPE è la versione a fare il match' : f.cpe === c.cpe ? 'la versione nella CPE la segue' : 'CPE modificata: verifica che contenga questa versione'}</div></dd>
        <dt>Posizione</dt><dd><input bind:value={f.tag} aria-label="Posizione" placeholder="es. nome stazione e IP" /></dd>
        <dt>Codice d'ordine</dt><dd><input bind:value={f.model} aria-label="Codice d'ordine" placeholder="es. 6ES7214-1AG40-0XB0" /></dd>
        <dt>CPE</dt>
        <dd>
          <input bind:value={f.cpe} aria-label="CPE" placeholder="cpe:2.3:o:vendor:product:version" />
          {#if f.cpe === c.cpe}{@render cpeSource()}{/if}
          <button type="button" class="link" title="In base ai dati salvati del componente"
            onclick={async () => (suggestions = await api(`/components/${id}/cpe-suggestions`))}>suggerisci</button>
          {#if suggestions}
            <ul>
              {#each suggestions as s}
                <li>{#if s.cpe}<button type="button" class="link" onclick={() => { f.cpe = s.cpe_full; picked = s; suggestions = null }}>{s.cpe_full}</button>{/if}
                  <span class="muted">[{s.source}] {s.info}</span></li>
              {:else}<li>Nessun candidato: inserisci la CPE a mano.</li>{/each}
            </ul>
          {/if}
        </dd>
        <dt>PURL</dt><dd><input bind:value={f.purl} aria-label="PURL" placeholder="pkg:pypi/nome@versione" /></dd>
        <dt>Dispositivo</dt>
        <dd>
          <div class="fixed">{#if link}{link.text} <span class="muted">(non ancora salvato)</span>{:else}{@render device()}{/if}</div>
          <div class="row">
            <DevicePicker label="Collega a…" onpick={(d) => (link = { action: 'link', device_id: d.id, text: d.name })} />
            <button type="button" class="small" onclick={() => (link = { action: 'reset', text: 'Abbinamento automatico' })} title="Lascia decidere al motore di abbinamento">Abbina automaticamente</button>
            <button type="button" class="small link" onclick={() => (link = { action: 'ignore', text: 'Ignorato' })}>Ignora</button>
          </div>
        </dd>
      </dl>
      <p class="muted">Nome, produttore, versione, codice d'ordine, CPE e PURL servono ad abbinare il componente agli advisory: al salvataggio il componente viene riscansionato subito.</p>
      <div class="form-actions"><button class="primary" disabled={busy}>{busy ? 'Salvataggio…' : 'Salva'}</button></div>
    </form>
  {:else}
    <section class="card view">
      {#if c.device?.photo_type}
        <a class="photo" href={`#/device/${c.device.id}`} title="Vai al dispositivo">
          <img src={`/api/devices/${c.device.id}/photo?v=${c.device.photo_at}`} alt={c.device.name} /></a>
      {/if}
      <dl>
        <dt>Nome</dt><dd>{c.name}</dd>
        <dt>Tipo</dt><dd>{c.type}</dd>
        <dt>Produttore</dt><dd>{c.vendor || '—'}</dd>
        <dt>Versione</dt><dd>{c.version || '—'}</dd>
        <dt>Posizione</dt><dd>{c.tag || '—'}</dd>
        <dt>Codice d'ordine</dt><dd>{c.model || '—'}</dd>
        <dt>CPE</dt><dd>{#if c.cpe}<code>{c.cpe}</code> {@render cpeSource()}{:else}—{/if}</dd>
        <dt>PURL</dt><dd>{#if c.purl}<code>{c.purl}</code>{:else}—{/if}</dd>
        <dt>Dispositivo</dt>
        <dd>{@render device()}
          {#if c.device_status === 'review' || c.device_status === 'new'} <a href="#/devices/review">rivedi</a>{/if}</dd>
        <dt>Licenze</dt><dd>{c.licenses || '—'}</dd>
        <dt>Vulnerabilità aperte</dt><dd><SeverityCounts {open} resolved={c.findings.length - Object.values(open).reduce((a, b) => a + b, 0)} /></dd>
      </dl>
      {#if changed}<p role="status"><b>{changed}</b></p>{/if}
    </section>
  {/if}

  <h2>Vulnerabilità collegate ({c.findings.length})</h2>
  <FindingsTable findings={c.findings} from={id} />
{/if}

<style>
  .view { display: flow-root; }
  .photo { float: right; margin: 0 0 1rem 1rem; }
  .photo img { display: block; max-width: min(16rem, 40vw); max-height: 16rem; object-fit: contain; }
</style>
