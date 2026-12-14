<script>
  import Sev from './ui/Sev.svelte'
  import Epss from './ui/Epss.svelte'
  import Status from './ui/Status.svelte'
  import Toggle from './ui/Toggle.svelte'
  import { onDestroy } from 'svelte'
  import { ui, api, json, when, ago, dur, num, SOURCE_TYPES, COUNT_LABEL, isActive } from './api.svelte.js'
  import { SEVERITIES } from './ui/theme.js'

  let { id } = $props()
  let s = $state(null)
  let draft = $state({})
  let keyValue = $state('')
  let keyDrop = $state(false)  // remove the stored key on Salva
  let keyCheck = $state(null)  // null | { ok, msg }: result of Verifica
  let busy = $state(false)
  let note = $state('')
  let mfilter = $state('')
  let monly = $state('') // '' | 'on' | 'off' | 'err'

  async function load() {
    s = await api(`/sources/${id}`)
  }
  function reset() {
    draft = { name: s.name, category: s.category, interval_hours: s.interval_hours }  // location is fixed: shown, not editable
  }

  let anyActive = $derived(s && (isActive(s) || s.members.some(isActive)))
  const timer = setInterval(() => { if (anyActive) load() }, 4000)
  onDestroy(() => clearInterval(timer))

  async function act(fn, msg = '') {
    busy = true
    note = ''
    try { await fn(); note = msg; return true } catch { return false } finally { busy = false; await load() }
  }
  const put = (data, msg) => act(() => api(`/sources/${id}`, json('PUT', data)), msg)
  const sync = (x) => act(() => api(`/sources/${x.id}/sync`, { method: 'POST' }))
  const stop = (x) => act(() => api(`/sources/${x.id}/stop`, { method: 'POST' }))
  const setMember = (m, enabled) => act(() => api(`/sources/${m.id}`, json('PUT', { enabled })))
  const setMembers = (enabled, ids = null) => act(() => api(`/sources/${id}/members`, json('POST', { enabled, ids })))
  async function saveSettings(e) {
    e.preventDefault()
    const changed = Object.fromEntries(Object.entries(draft).filter(([k, v]) => v !== s[k]))
    if (keyValue.trim()) changed.api_key = keyValue
    else if (keyDrop) changed.api_key = ''
    if (Object.keys(changed).length && await put(changed, 'Impostazioni salvate.')) { keyValue = ''; keyDrop = false; keyCheck = null }
  }
  async function verifyKey() {
    busy = true
    try {
      await api(`/sources/${id}/check-key`, json('POST', { api_key: keyValue }))
      keyCheck = { ok: true, msg: 'Key valida: premi Salva per usarla.' }
    } catch (e) {
      keyCheck = { ok: false, msg: e.message }
      ui.error = ''  // shown next to the field
    } finally { busy = false }
  }
  const refresh = () => act(async () => {
    const r = await api(`/sources/${id}/refresh-members`, { method: 'POST' })
    note = r.added ? `${r.added} nuovi membri aggiunti dall'elenco.` : 'Elenco già aggiornato: nessun nuovo membro.'
  }, '')

  let members = $derived((s?.members ?? []).filter((m) =>
    (!mfilter || m.name.toLowerCase().includes(mfilter.toLowerCase())) &&
    (!monly || (monly === 'on' ? m.enabled : monly === 'off' ? !m.enabled : m.status === 'errore'))))
  let sevTotal = $derived(s ? Object.values(s.severities).reduce((a, b) => a + b, 0) : 0)
  let enrich = $derived(s && COUNT_LABEL[s.type])

  load().then(reset)
</script>

{#if s}
  <div class="crumbs"><a href="#/sources">Fonti</a>{#if s.parent} › <a href={`#/source/${s.parent.id}`}>{s.parent.name}</a>{/if} › {s.name}</div>
  <h1>{s.name} <Status source={s} />{#if !s.enabled}<span class="pill">disabilitata</span>{/if}</h1>
  <p class="muted">{SOURCE_TYPES[s.type] ?? s.type}{s.category ? ` · ${s.category}` : ''}
    {#if s.parent && !s.parent.enabled} · <span class="err">il gruppo «{s.parent.name}» è disabilitato: questa fonte non viene usata</span>{/if}</p>

  <div class="stats">
    <div class="stat"><b>{num(s.advisories)}</b><span>{COUNT_LABEL[s.type] ?? 'advisory'}</span></div>
    {#if s.group}<div class="stat"><b>{s.members_enabled} / {s.members_total}</b><span>membri attivi</span></div>
      <div class="stat"><b class:err={s.members_error}>{s.members_error}</b><span>membri in errore</span></div>{/if}
    {#if !enrich}<div class="stat"><b>{num(s.findings)}</b><span>finding nei prodotti</span></div>{/if}
    <div class="stat"><b title={when(s.last_success_at)}>{ago(s.last_success_at)}</b><span>ultimo aggiornamento ok</span></div>
    <div class="stat"><b title={when(s.next_run_at)}>{s.parent ? 'col gruppo' : s.enabled && !isActive(s) ? ago(s.next_run_at) : '—'}</b><span>prossimo</span></div>
  </div>

  <div class="toolbar">
    {#if isActive(s)}
      <button class="danger" onclick={() => stop(s)} disabled={busy}>{s.running ? 'Interrompi' : 'Togli dalla coda'}</button>
    {:else}
      <button class="primary" onclick={() => sync(s)} disabled={busy || !s.enabled || (s.parent && !s.parent.enabled)}>Sincronizza ora</button>
    {/if}
    {#if !enrich}<a class="button" href="#/advisories" onclick={() => { sessionStorage.advSource = JSON.stringify({ id: s.id, name: s.name }) }}>Vedi tutti gli advisory</a>{/if}
    <span class="spacer"></span>
    {#if note}<span class="ok">{note}</span>{/if}
    <Toggle checked={s.enabled} label={s.enabled ? 'Attiva' : 'Disattivata'} onchange={(v) => put({ enabled: v })} />
  </div>
  {#if s.message}<p class="muted break"><strong>Ultimo esito:</strong> {s.message}</p>{/if}

  <div class="grid2">
    <form class="card settings" onsubmit={saveSettings}>
      <h2 style="margin-top:0">Impostazioni</h2>
      <dl>
        <dt>Nome</dt><dd><input bind:value={draft.name} required aria-label="Nome" /></dd>
        <dt>Categoria</dt><dd><input bind:value={draft.category} aria-label="Categoria" /></dd>
        <dt>Indirizzo</dt><dd><div class="fixed break">{s.location}</div>
          {#if s.group}<div class="muted">Elenco da cui il gruppo legge i membri.</div>{/if}</dd>
        {#if !s.parent}<dt>Intervallo</dt><dd><input type="number" min="1" bind:value={draft.interval_hours} class="narrow" aria-label="Intervallo ore" /> ore</dd>{/if}
        {#if s.type === 'nvd'}
          <dt>API key</dt><dd>
            <div class="row" style="margin:0">
              <input type="password" bind:value={keyValue} oninput={() => (keyCheck = null)} disabled={keyDrop}
                placeholder={s.api_key ? '••••••••' : 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'}
                autocomplete="off" aria-label="API key NVD" style="flex:1 1 12rem; min-width:0" />
              <button type="button" class="small" onclick={verifyKey} disabled={!keyValue.trim() || busy}>Verifica</button>
              {#if s.api_key_origin === 'fonte'}<button type="button" class="small" class:danger={!keyDrop} onclick={() => { keyDrop = !keyDrop; keyValue = ''; keyCheck = null }}>{keyDrop ? 'Mantieni' : 'Rimuovi'}</button>{/if}
            </div>
            {#if keyCheck}<div class={keyCheck.ok ? 'ok' : 'err'}>{keyCheck.msg}</div>
            {:else if keyDrop}<div class="warn">Verrà rimossa al salvataggio.</div>
            {:else}<div class="muted">
              {#if s.api_key}<span class="ok">Configurata</span> {s.api_key_origin === 'fonte' ? 'da questa pagina' : 'dalla variabile NVD_API_KEY'}.
              {:else}<span class="err">Assente</span>{/if}
            </div>{/if}
          </dd>
        {/if}
      </dl>
      <div class="form-actions"><button class="primary" disabled={busy}>Salva</button></div>
    </form>

    <div class="card">
      <h2 style="margin-top:0">Dettagli</h2>
      <dl>
        <dt>Tipo</dt><dd>{SOURCE_TYPES[s.type] ?? s.type}</dd>
        <dt>Stato</dt><dd>{s.status}{s.running_member ? ` · ora: ${s.running_member}` : ''}</dd>
        <dt>Ultimo avvio</dt><dd>{when(s.last_sync_at)}</dd>
        <dt>Ultimo ok</dt><dd>{when(s.last_success_at)}</dd>
        {#if s.watermark && !s.group}<dt>Punto di ripresa</dt><dd class="break muted">{s.watermark}</dd>{/if}
        {#if s.group}
          <dt>Nuovi membri</dt><dd><label><input type="checkbox" checked={s.options?.auto_enable}
            onchange={(e) => put({ auto_enable: e.target.checked }, 'Impostazione salvata.')} /> attivali automaticamente</label>
            <div class="muted">Ad ogni sincronizzazione il gruppo rilegge l'elenco e aggiunge i nuovi {s.type === 'csaf_agg' ? 'produttori' : 'ecosistemi'}.</div></dd>
        {/if}
      </dl>
    </div>
  </div>

  {#if s.group}
    <h2>Membri <span class="muted">({s.members_total})</span></h2>
    <div class="toolbar">
      <input placeholder="Cerca…" bind:value={mfilter} aria-label="Cerca membro" />
      <div class="chips">
        {#each [['', 'tutti'], ['on', 'attivi'], ['off', 'disattivi'], ['err', 'in errore']] as [k, t]}
          <button class:on={monly === k} onclick={() => (monly = k)}>{t}</button>
        {/each}
      </div>
      <span class="spacer"></span>
      <button class="small" onclick={() => setMembers(true, mfilter || monly ? members.map((m) => m.id) : null)} disabled={busy}>Attiva {mfilter || monly ? 'filtrati' : 'tutti'}</button>
      <button class="small" onclick={() => setMembers(false, mfilter || monly ? members.map((m) => m.id) : null)} disabled={busy}>Disattiva {mfilter || monly ? 'filtrati' : 'tutti'}</button>
      <button class="small" onclick={refresh} disabled={busy}>Rileggi elenco</button>
    </div>
    <div class="table-wrap">
    <table>
      <thead><tr><th>Attivo</th><th>{s.type === 'csaf_agg' ? 'Produttore' : 'Ecosistema'}</th><th class="num">Advisory</th><th>Stato</th><th>Ultimo ok</th><th></th></tr></thead>
      <tbody>
      {#each members as m (m.id)}
        <tr>
          <td><input type="checkbox" checked={m.enabled} onchange={(e) => setMember(m, e.target.checked)} aria-label={`Attiva ${m.name}`} /></td>
          <td><a href={`#/source/${m.id}`}>{m.name}</a><div class="muted clip" style="max-width:26rem" title={m.location}>{m.location}</div></td>
          <td class="num">{num(m.advisories)}</td>
          <td style="max-width:24rem"><Status source={m} />
            {#if m.message}<div class="muted clip" title={m.message}>{m.message}</div>{/if}</td>
          <td class="nowrap" title={when(m.last_success_at)}>{ago(m.last_success_at)}</td>
          <td>{#if isActive(m)}<button class="small danger" onclick={() => stop(m)} disabled={busy}>{m.running ? 'Interrompi' : 'Togli dalla coda'}</button>
            {:else}<button class="small" onclick={() => sync(m)} disabled={busy || !m.enabled || !s.enabled}>Sincronizza</button>{/if}</td>
        </tr>
      {:else}
        <tr><td colspan="6" class="muted">{s.members_total ? 'Nessun membro corrisponde al filtro.' : "Nessun membro: usa «Rileggi elenco» o sincronizza il gruppo."}</td></tr>
      {/each}
      </tbody>
    </table>
    </div>
  {/if}

  {#if !enrich && sevTotal}
    <h2>Severità</h2>
    <div class="row">
      {#each SEVERITIES.filter((k) => s.severities[k]) as k}
        <Sev severity={k}>{k} · {num(s.severities[k])}</Sev>
      {/each}
    </div>
  {/if}

  {#if s.recent.length}
    <h2>Ultimi advisory</h2>
    <div class="table-wrap">
    <table>
      <thead><tr><th>ID</th><th>Titolo</th><th>Severità</th><th class="num">EPSS</th>{#if s.group}<th>Membro</th>{/if}<th>Modificato</th></tr></thead>
      <tbody>
      {#each s.recent as a (a.pk)}
        <tr>
          <td class="nowrap"><a href={`#/advisory/${a.pk}`}>{a.id}</a>{#if a.kev} <span class="badge kev">KEV</span>{/if}{#if a.eukev} <span class="badge eukev">EU KEV</span>{/if}</td>
          <td class="clip" style="max-width:32rem" title={a.title}>{a.title}</td>
          <td><Sev severity={a.severity} cvss={a.cvss} /></td>
          <td class="num"><Epss value={a.epss} /></td>
          {#if s.group}<td><a href={`#/source/${a.source_id}`}>{a.source}</a></td>{/if}
          <td class="nowrap">{when(a.modified)}</td>
        </tr>
      {/each}
      </tbody>
    </table>
    </div>
  {/if}

  <h2>Log</h2>
  <div class="table-wrap">
  <table class="log">
    <thead><tr><th>Inizio (UTC)</th><th>Fonte</th><th>Avvio</th><th>Esito</th><th class="num">Durata</th><th>Dettaglio</th></tr></thead>
    <tbody>
    {#each s.log as l (l.id)}
      <tr>
        <td class="nowrap">{when(l.started_at)}</td>
        <td>{l.source_name}</td>
        <td class="muted">{l.trigger}</td>
        <td><Status status={l.status} /></td>
        <td class="num nowrap">{dur(l.seconds)}</td>
        <td class="break">{l.message}</td>
      </tr>
    {:else}
      <tr><td colspan="6" class="muted">Nessuna esecuzione registrata{s.parent ? ': i membri sono sincronizzati dal gruppo, vedi il log del gruppo' : ''}.</td></tr>
    {/each}
    </tbody>
  </table>
  </div>
{/if}
