<script>
  import Tag from './ui/Tag.svelte'
  import Status from './ui/Status.svelte'
  import { onDestroy } from 'svelte'
  import { api, json, when, ago, dur, num, COUNT_LABEL, ENRICH_TYPES, isActive } from './api.svelte.js'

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

<div class="page-head"><h1>Fonti</h1></div>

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
  <!-- <button onclick={load}>Aggiorna</button> -->
</div>

{#snippet group(title, hint, items)}
  <li class="list-head">{title} <span>· {items.length} · {hint}</span></li>
  {#each items as s (s.id)}
    <li class="item" class:off={!s.enabled}>
      <div class="item-main stack" style:--gap="var(--s1)">
        <a class="name truncate" href={`#/source/${s.id}`}>{s.name}</a>
        <div class="cluster" style:--gap="var(--s1) var(--s2)">
          <span class="badge">{s.group ? 'GRUPPO' : s.type.toUpperCase()}</span>
          <Tag value={s.category} />
          {#if s.group}<span class="muted" title={`${s.members_enabled} su ${s.members_total} membri attivi`}>{s.members_total ? Math.round(100 * s.members_enabled / s.members_total) : 0}% membri attivi</span>{/if}
          {#if s.group && s.members_error}<span class="pill err">{s.members_error} membri in errore</span>{/if}
          {#if s.type === 'nvd' && !s.api_key}<span class="pill queue">senza API key · ~10× più lento</span>{/if}
        </div>
      </div>
      <div class="item-status stack" style:--gap="var(--s1)">
        <div class="cluster"><Status source={s} />{#if s.running_member}<span class="muted truncate">{s.running_member}</span>{/if}</div>
        {#if s.message}<div class="muted msg truncate" title={s.message.split(' · ').join('\n')}>{s.message.split(' · ')[0]}</div>{/if}
      </div>
      <dl class="facts">
        <div><dt>Dati</dt><dd>{num(s.advisories)}<small>{COUNT_LABEL[s.type] ?? 'advisory'}</small></dd></div>
        <div><dt>Ultimo ok</dt><dd title={when(s.last_success_at)}>{ago(s.last_success_at) || '—'}</dd></div>
        <div><dt>Prossimo</dt><dd title={when(s.next_run_at)}>{s.enabled && !isActive(s) ? ago(s.next_run_at) : '—'}<small>ogni {s.interval_hours} h</small></dd></div>
      </dl>
      <div class="item-actions">
        {#if isActive(s)}
          <button class="small danger" onclick={() => stop(s)} disabled={busy}>{s.running ? 'Interrompi' : 'Annulla'}</button>
        {:else}
          <button class="small" onclick={() => sync(s)} disabled={!s.enabled || busy} title={s.enabled ? '' : 'Attiva la fonte per sincronizzarla'}>Sincronizza</button>
        {/if}
      </div>
    </li>
  {/each}
{/snippet}

<ul class="list" aria-label="Fonti">
  {@render group('Advisory', 'producono vulnerabilità', list.filter((s) => !ENRICH_TYPES.includes(s.type)))}
  {@render group('Arricchimento', 'aggiungono KEV ed EPSS alle CVE', list.filter((s) => ENRICH_TYPES.includes(s.type)))}
</ul>

<style>
  .name { font-weight: 600; }
  .msg { font-size: .78rem; }
  /* fixed width: switching Sincronizza / Interrompi / Togli dalla coda must not resize the row */
  .item-actions { flex-direction: column; align-items: flex-end; gap: var(--s2); width: 9.5rem; }
  .item-actions button { width: 100%; text-align: center; }
</style>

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
      <td><Status status={l.status} /></td>
      <td class="num nowrap">{dur(l.seconds)}</td>
      <td class="break">{l.message}</td>
    </tr>
  {:else}
    <tr><td colspan="6" class="muted">Nessuna esecuzione registrata.</td></tr>
  {/each}
  </tbody>
</table>
</div>
