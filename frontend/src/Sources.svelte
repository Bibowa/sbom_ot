<script>
  import { onDestroy } from 'svelte'
  import { api, json, when, ago, dur, num, COUNT_LABEL, isActive, sourcePill, logPill } from './api.svelte.js'

  let list = $state([])
  let log = $state([])
  let logSource = $state('')
  let busy = $state(false)

  async function load() {
    list = await api('/sources')
    log = await api(`/sync-log?limit=50${logSource ? `&source_id=${logSource}` : ''}`)
  }

  let anyActive = $derived(list.some(isActive))
  // refresh fast while something is queued or running, slowly otherwise (scheduled runs)
  let tick = 0
  const timer = setInterval(() => { tick++; if (anyActive || tick % 8 === 0) load() }, 4000)
  onDestroy(() => clearInterval(timer))

  let running = $derived(list.find((s) => s.running))
  let queued = $derived(list.filter((s) => !s.running && s.status === 'in coda'))
  let errors = $derived(list.filter((s) => s.enabled && (s.status === 'errore' || s.members_error)))

  async function act(fn) {
    busy = true
    try { await fn(); return true } catch { return false } finally { busy = false; load() }
  }
  const toggle = (s, enabled) => act(() => api(`/sources/${s.id}`, json('PUT', { enabled })))
  const sync = (s) => act(() => api(`/sources/${s.id}/sync`, { method: 'POST' }))
  const stop = (s) => act(() => api(`/sources/${s.id}/stop`, { method: 'POST' }))
  const syncAll = () => act(() => api('/sources/sync-all', { method: 'POST' }))

  load()
</script>

<div class="crumbs">Amministrazione</div>
<div class="page-head"><h1>Fonti</h1></div>
<p class="muted">Le fonti sono fisse: si modificano dalla loro pagina (clic sul nome). I <strong>gruppi</strong>
  (CERT@VDE, OSV) raccolgono molti produttori o ecosistemi: nella pagina del gruppo scegli quali membri attivare.
  Lo scheduler aggiorna una fonte alla volta quando scade il suo intervallo; le fonti disabilitate non entrano
  nelle scansioni. Orari in UTC. Sigle: vedi il <a href="#/glossary">glossario</a>.</p>

<div class="stats">
  <div class="stat"><b>{list.filter((s) => s.enabled).length} / {list.length}</b><span>fonti attive</span></div>
  <div class="stat"><b>{running ? running.name : '—'}</b><span>in esecuzione{running?.running_member ? ` · ${running.running_member}` : ''}</span></div>
  <div class="stat"><b>{queued.length}</b><span>in coda</span></div>
  <div class="stat"><b class:err={errors.length}>{errors.length}</b><span>con errori</span></div>
</div>

<div class="toolbar">
  <button class="primary" onclick={syncAll} disabled={busy}>Sincronizza tutte le attive</button>
  {#if running}<button class="danger" onclick={() => stop(running)} disabled={busy}>Interrompi «{running.name}»</button>{/if}
  <span class="spacer"></span>
  <button onclick={load}>Aggiorna</button>
</div>

<div class="table-wrap">
<table>
  <thead><tr><th>Attiva</th><th>Fonte</th><th>Ogni</th><th class="num">Dati</th><th>Stato</th><th>Ultimo ok</th><th>Prossimo</th><th></th></tr></thead>
  <tbody>
  {#each list as s (s.id)}
    {@const [cls, label] = sourcePill(s)}
    <tr>
      <td><input type="checkbox" checked={s.enabled} onchange={(e) => toggle(s, e.target.checked)} aria-label={`Abilita ${s.name}`} /></td>
      <td><a href={`#/source/${s.id}`}><strong>{s.name}</strong></a>
        <div class="muted">{s.group ? 'GRUPPO' : s.type.toUpperCase()}{s.category ? ` · ${s.category}` : ''}</div>
        {#if s.group}<div class="muted">{s.members_enabled} / {s.members_total} membri attivi
          {#if s.members_error}· <span class="err">{s.members_error} in errore</span>{/if}</div>{/if}
        {#if s.type === 'nvd' && !s.api_key}<div class="muted"><span class="err">senza API key</span> — download ~10× più lento</div>{/if}</td>
      <td class="nowrap">{s.interval_hours} h</td>
      <td class="num">{num(s.advisories)}<div class="muted">{COUNT_LABEL[s.type] ?? 'advisory'}</div></td>
      <td style="max-width:24rem"><span class="pill {cls}">{label}</span>
        {#if s.running_member}<span class="muted"> · {s.running_member}</span>{/if}
        {#if s.message}<div class="muted clip" title={s.message}>{s.message}</div>{/if}</td>
      <td class="nowrap" title={when(s.last_success_at)}>{ago(s.last_success_at)}</td>
      <td class="nowrap" title={when(s.next_run_at)}>{s.enabled && !isActive(s) ? ago(s.next_run_at) : '—'}</td>
      <td><div class="actions">
        {#if isActive(s)}
          <button class="small danger" onclick={() => stop(s)} disabled={busy}>{s.running ? 'Interrompi' : 'Togli dalla coda'}</button>
        {:else}
          <button class="small" onclick={() => sync(s)} disabled={!s.enabled || busy}>Sincronizza ora</button>
        {/if}
        <a class="small button" href={`#/source/${s.id}`}>Dettagli</a>
      </div></td>
    </tr>
  {/each}
  </tbody>
</table>
</div>

<h2>Log delle sincronizzazioni</h2>
<div class="toolbar">
  <select bind:value={logSource} onchange={load} aria-label="Filtra log per fonte">
    <option value="">Tutte le fonti</option>
    {#each list as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
  </select>
  <span class="muted">Ultime 50 esecuzioni, conservate 90 giorni. Un gruppo riassume i suoi membri in una riga.</span>
</div>
<div class="table-wrap">
<table class="log">
  <thead><tr><th>Inizio (UTC)</th><th>Fonte</th><th>Avvio</th><th>Esito</th><th class="num">Durata</th><th>Dettaglio</th></tr></thead>
  <tbody>
  {#each log as l (l.id)}
    <tr>
      <td class="nowrap">{when(l.started_at)}</td>
      <td><a href={`#/source/${l.source_id}`}>{l.source_name}</a></td>
      <td class="muted">{l.trigger}</td>
      <td><span class="pill {logPill(l.status)}">{l.status}</span></td>
      <td class="num nowrap">{dur(l.seconds)}</td>
      <td class="break">{l.message}</td>
    </tr>
  {:else}
    <tr><td colspan="6" class="muted">Nessuna esecuzione registrata.</td></tr>
  {/each}
  </tbody>
</table>
</div>
