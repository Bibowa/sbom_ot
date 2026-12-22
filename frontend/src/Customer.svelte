<script>
  // one customer: contacts and contract, linked objects (lines), which of their devices to notify about, history
  import { api, can, json, loadNotifications } from './api.svelte.js'
  import CustomerForm from './customers/CustomerForm.svelte'
  import NotificationCard from './customers/NotificationCard.svelte'
  import DeviceReport from './customers/DeviceReport.svelte'
  import SeverityCounts from './inventory/SeverityCounts.svelte'
  import Tag from './ui/Tag.svelte'
  import Toggle from './ui/Toggle.svelte'
  import { contractPill, day, daysText, MIN_SEV } from './customers/customers.js'

  let { id } = $props()
  let c = $state(null), smtp = $state(false), templates = $state([]), reporting = $state(null), editing = $state(false)
  let muted = $state([])  // working copy while editing

  async function load() {
    const [detail, notes] = await Promise.all([api(`/customers/${id}`), loadNotifications()])
    c = detail; smtp = notes.smtp; templates = notes.templates
  }
  async function save(data) { await api(`/customers/${id}`, json('PUT', { ...data, muted })); editing = false; await load() }
  async function remove() {
    if (!confirm(`Eliminare "${c.name}" con lo storico delle sue notifiche? I suoi oggetti restano, senza cliente.`)) return
    await api(`/customers/${id}`, { method: 'DELETE' })
    loadNotifications()
    location.hash = '#/customers'
  }
  load()
</script>

<!-- which devices to notify about: switches in edit mode, saved with the rest -->
{#snippet devices()}
  {#if c.devices.length}
    <h2>Dispositivi della linea</h2>
    <p class="muted">{editing ? 'Disattiva i dispositivi per cui il cliente non va avvisato. Quelli delle linee appena collegate compaiono dopo il salvataggio.' : 'Le vulnerabilità di firmware e moduli contano per il loro dispositivo.'}</p>
    <div class="table-wrap"><table>
      <thead><tr><th>Notifica</th><th>Dispositivo</th><th>Tipo</th><th>Codice ordine</th><th class="num">Unità</th><th>Oggetti</th><th>Vulnerabilità aperte</th>{#if !editing}<th></th>{/if}</tr></thead>
      <tbody>{#each c.devices as d (d.key)}
        <tr>
          <td>{#if editing}<Toggle checked={!muted.includes(d.key)} aria-label={`Notifica per ${d.name}`}
              onchange={(on) => (muted = on ? muted.filter((k) => k !== d.key) : [...muted, d.key])} />
            {:else}<span class="pill" class:ok={!d.muted}>{d.muted ? 'no' : 'sì'}</span>{/if}</td>
          <td><b>{d.name}</b><div class="muted">{d.vendor}</div></td><td><Tag value={d.type} /></td><td>{d.model}</td><td class="num">{d.units}</td>
          <td>{d.objects.join(', ')}</td><td><SeverityCounts open={d.open} resolved={0} /></td>
          {#if !editing}<td>{#if can('pso') && Object.keys(d.open).length}<button class="small" onclick={() => (reporting = d)}>Segnala</button>{/if}</td>{/if}
        </tr>{/each}</tbody>
    </table></div>
  {/if}
{/snippet}

{#if c}
  {@const [cls, text] = contractPill(c)}
  <div class="crumbs"><a href="#/customers">Clienti</a> › {c.name}</div>
  <div class="page-head"><h1>{c.name}</h1><span class="pill {cls}">{text}</span></div>

  {#if editing}
    <CustomerForm value={c} onsave={save} oncancel={() => (editing = false)} label="Salva">{@render devices()}</CustomerForm>
  {:else}
    <div class="grid2">
      <section class="card">
        <div class="row"><strong>Anagrafica</strong><span class="spacer"></span>
          {#if can('customers')}<button class="small" onclick={() => { muted = [...c.muted]; editing = true }}>Modifica</button>
            <button class="small link danger" onclick={remove}>Elimina</button>{/if}</div>
        <dl>
          <dt>Referente</dt><dd>{c.contact || '—'}</dd>
          <dt>Email</dt><dd>{#each c.emails as e}<div><a href={`mailto:${e}`}>{e}</a></div>{:else}<span class="warn">mancante: le notifiche non possono partire</span>{/each}</dd>
          <dt>Telefono</dt><dd>{c.phone || '—'}</dd>
          <dt>Indirizzo</dt><dd>{c.address || '—'}</dd>
          {#if c.notes}<dt>Note</dt><dd style="white-space:pre-wrap">{c.notes}</dd>{/if}
        </dl>
      </section>
      <section class="card">
        <div class="row"><strong>Manutenzione cyber</strong></div>
        <dl>
          <dt>Contratto</dt><dd>{c.contract ? c.contract_ref || 'presente' : 'assente'}</dd>
          {#if c.contract}<dt>Inizio</dt><dd>{day(c.contract_start)}</dd>
            <dt>Scadenza</dt><dd>{day(c.contract_end)} <span class="muted">{daysText(c.days_left)}</span></dd>{/if}
          <dt>Notifiche</dt><dd>{c.notify ? MIN_SEV.find(([v]) => v === c.min_severity)[1] : 'disattivate'}
            {#if c.notify && !['attivo', 'in scadenza'].includes(c.contract_state)}<div class="muted">Sospese: serve un contratto valido.</div>{/if}</dd>
        </dl>
      </section>
    </div>
  {/if}

  {#if !editing}
    <h2>Linee e oggetti collegati</h2>
    <div class="cluster">
      {#each c.objects as o (o.id)}<span class="pill"><a href={`#/product/${o.id}`}>{o.name}</a></span>
      {:else}<span class="muted">Nessuno: collegali con «Modifica».</span>{/each}
    </div>
    {@render devices()}
  {/if}

  {#if reporting}
    <DeviceReport customer={c} device={reporting} {smtp} {templates} onclose={(sent) => { reporting = null; if (sent) load() }} />
  {/if}

  {#if c.notifications.length}
    <h2>Notifiche</h2>
    {#each c.notifications as n (n.id)}<NotificationCard {n} {smtp} {templates} onchange={load} />{/each}
  {/if}
{/if}
