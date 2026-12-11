<script>
  // one component of an object's SBOM: identification (order number, CPE, PURL) and its vulnerabilities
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
  // the server rescans the component after a change: reload to show the new matches
  // every field is editable: without a CPE the version (and name, vendor) is what matches the advisories
  let changed = $state('')
  async function set(data) {
    const r = await api(`/components/${id}`, json('PUT', data))
    changed = r.new_findings || r.removed_findings
      ? `Riscansionato: ${r.new_findings} nuove vulnerabilità, ${r.removed_findings} non più corrispondenti rimosse (quelle già valutate restano).` : ''
    suggestions = null
    await load()
  }
  const TYPES = ['device', 'firmware', 'operating-system', 'application', 'library', 'framework', 'container']

  // catalog device link: chosen by hand, ignored, or given back to the matching engine
  const STATUS = { auto: 'automatico', manual: 'manuale', review: 'da rivedere', new: 'nuovo, non nel catalogo', ignored: 'ignorato' }
  let changing = $state(false)
  async function setDevice(body) {
    await api(`/components/${id}/device`, json('PUT', body))
    changing = false
    await load()
  }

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
    {#if c.device_id}<a class="button small" href={`#/device/${c.device_id}`}>Vai al dispositivo</a>
    {:else}<button class="small" onclick={makeDevice} title="Aggiungi alla lista dispositivi con nome, produttore, codice d'ordine e CPE del componente">+ Crea dispositivo</button>{/if}
    <button class="small link danger" onclick={remove}>Elimina componente</button></div>

  <section class="card">
    <dl>
      <dt>Nome</dt><dd><input value={c.name} onchange={(e) => set({ name: e.target.value })} aria-label="Nome" required /></dd>
      <dt>Tipo</dt>
      <dd><select value={c.type} onchange={(e) => set({ type: e.target.value })} aria-label="Tipo">
        {#each TYPES.includes(c.type) ? TYPES : [c.type, ...TYPES] as t}<option>{t}</option>{/each}</select></dd>
      <dt>Produttore</dt><dd><input value={c.vendor} onchange={(e) => set({ vendor: e.target.value })} aria-label="Produttore" /></dd>
      <dt>Versione</dt>
      <dd><input value={c.version} onchange={(e) => set({ version: e.target.value })} aria-label="Versione" placeholder="es. 4.2.0" />
        <span class="muted">{c.cpe ? 'la versione nella CPE la segue' : 'senza CPE è la versione a fare il match'}</span></dd>
      <dt>Posizione</dt><dd><input value={c.tag} onchange={(e) => set({ tag: e.target.value })} aria-label="Posizione" placeholder="es. nome stazione e IP" /></dd>
      <dt>Codice d'ordine</dt>
      <dd><input value={c.model} onchange={(e) => set({ model: e.target.value })} aria-label="Codice d'ordine" placeholder="es. 6ES7214-1AG40-0XB0" /></dd>
      <dt>CPE</dt>
      <dd>
        <input value={c.cpe} onchange={(e) => set({ cpe: e.target.value })} aria-label="CPE" class="wide" placeholder="cpe:2.3:o:vendor:product:version" />
        {#if c.cpe_source}<span class="muted" title={c.cpe_source.startsWith('auto') ? 'Assegnata automaticamente: verificala' : ''}>(origine: {c.cpe_source})</span>{/if}
        <button class="link" onclick={async () => (suggestions = await api(`/components/${id}/cpe-suggestions`))}>suggerisci</button>
        {#if suggestions}
          <ul>
            {#each suggestions as s}
              <li>{#if s.cpe}<button class="link" onclick={() => set({ cpe: s.cpe_full, cpe_source: s.source })}>{s.cpe_full}</button>{/if}
                <span class="muted">[{s.source}] {s.info}</span></li>
            {:else}<li>Nessun candidato: inserisci la CPE a mano.</li>{/each}
          </ul>
        {/if}
      </dd>
      <dt>PURL</dt>
      <dd><input value={c.purl} onchange={(e) => set({ purl: e.target.value })} aria-label="PURL" class="wide" placeholder="pkg:pypi/nome@versione" /></dd>
      <dt>Dispositivo</dt>
      <dd>
        {#if c.device}<a href={`#/device/${c.device.id}`}>{c.device.name}</a> <code>{c.device.uid}</code>{:else}—{/if}
        {#if c.device_status}<span class="muted">({STATUS[c.device_status]})</span>{/if}
        {#if c.device_status === 'review' || c.device_status === 'new'} <a href="#/devices/review">rivedi</a>{/if}
        <button class="link" onclick={() => (changing = !changing)}>cambia</button>
        {#if changing}
          <div class="row">
            <DevicePicker label="Collega a…" onpick={(d) => setDevice({ action: 'link', device_id: d.id })} />
            <button class="small" onclick={() => setDevice({ action: 'reset' })} title="Lascia decidere al motore di abbinamento">Abbina automaticamente</button>
            <button class="small link" onclick={() => setDevice({ action: 'ignore' })}>Ignora</button>
          </div>
        {/if}
      </dd>
      <dt>Licenze</dt><dd>{c.licenses || '—'}</dd>
      <dt>Vulnerabilità aperte</dt><dd><SeverityCounts {open} resolved={c.findings.length - Object.values(open).reduce((a, b) => a + b, 0)} /></dd>
    </dl>
    {#if changed}<p><b>{changed}</b></p>{/if}
    <p class="muted">Nome, produttore, versione, codice d'ordine, CPE e PURL servono ad abbinare il componente agli advisory: dopo una modifica il componente viene riscansionato subito.</p>
  </section>

  <h2>Vulnerabilità collegate ({c.findings.length})</h2>
  <FindingsTable findings={c.findings} />
{/if}
