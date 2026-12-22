<script>
  // customers (contacts, maintenance contract and its expiry) and the notifications to send them
  import { api, can, json, loadNotifications, ui } from './api.svelte.js'
  import CustomerForm from './customers/CustomerForm.svelte'
  import NotificationCard from './customers/NotificationCard.svelte'
  import MailTemplates from './customers/MailTemplates.svelte'
  import { contractPill, day, daysText } from './customers/customers.js'

  let { tab = '' } = $props()
  let customers = $state([]), notes = $state({ smtp: false, items: [] })
  let loaded = $state(false), adding = $state(false), filter = $state(''), contract = $state('')
  const STATES = [['', 'Tutti'], ['attivo', 'Attivo'], ['in scadenza', 'In scadenza'], ['scaduto', 'Scaduto'], ['futuro', 'Non ancora attivo'], ['assente', 'Senza contratto']]

  async function load() { [customers, notes] = await Promise.all([api('/customers'), loadNotifications()]); loaded = true }
  async function create(data) {
    const c = await api('/customers', json('POST', data))
    location.hash = `#/customer/${c.id}`
  }
  // nearest deadline first, customers without one at the end
  let shown = $derived(customers
    .filter((c) => (!contract || c.contract_state === contract) && `${c.name} ${c.contact} ${c.emails.join(' ')} ${c.objects.join(' ')}`.toLowerCase().includes(filter.toLowerCase()))
    .toSorted((a, b) => (a.days_left ?? Infinity) - (b.days_left ?? Infinity) || a.name.localeCompare(b.name)))
  let drafts = $derived(notes.items.filter((n) => n.status === 'draft'))
  let closed = $derived(notes.items.filter((n) => n.status !== 'draft'))
  load()
</script>

<div class="page-head">
  <h1>Clienti</h1><span class="spacer"></span>
  {#if !tab && can('customers')}<button class="primary" onclick={() => (adding = !adding)}>{adding ? 'Annulla' : '+ Nuovo cliente'}</button>{/if}
</div>
<div class="tabs" role="tablist">
  <button role="tab" aria-selected={!tab} class:on={!tab} onclick={() => (location.hash = '#/customers')}>Anagrafica ({customers.length})</button>
  <button role="tab" aria-selected={tab === 'notifications'} class:on={tab === 'notifications'} onclick={() => (location.hash = '#/customers/notifications')}>Notifiche{ui.drafts ? ` (${ui.drafts} da inviare)` : ''}</button>
  <button role="tab" aria-selected={tab === 'templates'} class:on={tab === 'templates'} onclick={() => (location.hash = '#/customers/templates')}>Modelli</button>
</div>

{#if tab === 'templates'}
  <MailTemplates />
{:else if tab}
  <p class="muted">Dopo ogni aggiornamento delle fonti, le nuove vulnerabilità sui dispositivi dei clienti con contratto valido finiscono qui. Solo il PSO può inviarle, a mano: nulla parte in automatico.
    {#if !notes.smtp && can('pso')}Server di posta non configurato: scarica l'email e inviala dal tuo programma di posta.{/if}</p>
  {#each drafts as n (n.id)}<NotificationCard {n} smtp={notes.smtp} templates={notes.templates} showCustomer onchange={load} />
  {:else}{#if loaded}<p class="card">Nessuna notifica da inviare.</p>{/if}{/each}
  {#if closed.length}<h2>Storico</h2>{#each closed as n (n.id)}<NotificationCard {n} showCustomer onchange={load} />{/each}{/if}
{:else}
  {#if adding}<CustomerForm onsave={create} label="Crea cliente" />{/if}
  <div class="toolbar">
    <input type="search" placeholder="Cerca cliente, referente, email, oggetto…" bind:value={filter} aria-label="Cerca cliente" style="flex:1 1 14rem; min-width:0" />
    <select bind:value={contract} aria-label="Contratto">{#each STATES as [v, t]}<option value={v}>{v ? t : 'Contratto: tutti'}</option>{/each}</select>
  </div>
  <div class="table-wrap"><table>
    <thead><tr><th>Cliente</th><th>Email</th><th>Manutenzione cyber</th><th>Scadenza</th><th>Oggetti</th></tr></thead>
    <tbody>
    {#each shown as c (c.id)}
      {@const [cls, text] = contractPill(c)}
      <tr>
        <td><a href={`#/customer/${c.id}`}><b>{c.name}</b></a>{#if c.contact}<div class="muted">{c.contact}</div>{/if}</td>
        <td>{#each c.emails as e}<div>{e}</div>{:else}<span class="warn">mancante</span>{/each}</td>
        <td><span class="pill {cls}">{text}</span></td>
        <td class="nowrap">{c.contract ? day(c.contract_end) : '—'}<div class="muted">{daysText(c.days_left)}</div></td>
        <td>{c.objects.join(', ') || '—'}</td>
      </tr>
    {:else}{#if loaded}<tr><td colspan="5" class="muted">{customers.length ? 'Nessun cliente corrisponde ai filtri.' : 'Nessun cliente: creane uno e collega i suoi oggetti.'}</td></tr>{/if}{/each}
    </tbody>
  </table></div>
{/if}
