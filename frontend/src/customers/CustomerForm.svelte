<script>
  // create / edit a customer: contacts, cyber maintenance contract, linked objects, what to be notified about.
  // Nothing is saved before the button; children: more fields of the caller, above it
  import { api, can } from '../api.svelte.js'
  import Toggle from '../ui/Toggle.svelte'
  import { MIN_SEV } from './customers.js'
  let { value = {}, onsave, oncancel, label, children } = $props()
  // svelte-ignore state_referenced_locally
  let f = $state({ name: '', contact_first: '', contact_last: '', phone: '', address: '', notes: '', contract: false, contract_ref: '', notify: true, min_severity: 'HIGH',
    ...value, contract_start: value.contract_start ?? '', contract_end: value.contract_end ?? '', emails: (value.emails ?? []).join('\n'),
    objects: (value.objects ?? []).map((o) => o.id) })
  // linkable: free objects and the ones this customer had when the form opened
  let products = $state([]), pick = $state('')
  // svelte-ignore state_referenced_locally
  api('/products').then((all) => (products = all.filter((p) => !p.customer_id || p.customer_id === value.id)))
  let linked = $derived(products.filter((p) => f.objects.includes(p.id)))
  let free = $derived(products.filter((p) => !f.objects.includes(p.id)))
  let busy = $state(false)
  async function submit(e) {
    e.preventDefault()
    busy = true
    try {
      await onsave({ ...$state.snapshot(f), emails: f.emails.split(/[\s,;]+/).filter(Boolean),
        contract_start: f.contract_start || null, contract_end: f.contract_end || null })
    } finally { busy = false }
  }
</script>

<form class="card custform" onsubmit={submit}>
  <label>Ragione sociale <input bind:value={f.name} required maxlength="200" /></label>
  <label>Nome referente <input bind:value={f.contact_first} maxlength="100" /></label>
  <label>Cognome referente <input bind:value={f.contact_last} maxlength="200" /></label>
  <label>Telefono <input type="tel" bind:value={f.phone} maxlength="50" /></label>
  <label>Indirizzo <input bind:value={f.address} maxlength="300" /></label>
  <label class="full">Email per le notifiche (una per riga) <textarea bind:value={f.emails} rows="2" placeholder="sicurezza@cliente.it"></textarea></label>
  <fieldset class="full">
    <legend>Manutenzione cyber</legend>
    <Toggle label="Contratto presente" checked={f.contract} onchange={(v) => (f.contract = v)} />
    {#if f.contract}
      <label>Riferimento <input bind:value={f.contract_ref} maxlength="100" /></label>
      <label>Inizio <input type="date" bind:value={f.contract_start} /></label>
      <label>Scadenza <input type="date" bind:value={f.contract_end} min={f.contract_start || undefined} /></label>
    {/if}
  </fieldset>
  <fieldset class="full">
    <legend>Notifiche</legend>
    <Toggle label="Prepara notifiche" checked={f.notify} onchange={(v) => (f.notify = v)} />
    {#if f.notify}<label>Severità <select bind:value={f.min_severity}>{#each MIN_SEV as [v, t]}<option value={v}>{t}</option>{/each}</select></label>{/if}
    {#if f.notify && !f.contract}<span class="muted">Si attivano solo con un contratto valido.</span>{/if}
  </fieldset>
  <fieldset class="full">
    <legend>Linee e oggetti collegati</legend>
    {#each linked as p (p.id)}
      <span class="pill">{p.name}{#if can('portfolio')}<button type="button" class="link" onclick={() => (f.objects = f.objects.filter((i) => i !== p.id))} aria-label={`Scollega ${p.name}`}>×</button>{/if}</span>
    {:else}<span class="muted">Nessuno.</span>{/each}
    {#if can('portfolio') && free.length}
      <select bind:value={pick} onchange={() => { if (pick) f.objects.push(pick); pick = '' }} aria-label="Collega un oggetto">
        <option value="">+ Collega…</option>
        {#each free as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
      </select>
    {/if}
  </fieldset>
  <label class="full">Note <textarea bind:value={f.notes} rows="2"></textarea></label>
  {#if children}<div class="full">{@render children()}</div>{/if}
  <div class="full actions"><button class="primary" disabled={busy}>{label}</button>
    {#if oncancel}<button type="button" onclick={oncancel}>Annulla</button>{/if}</div>
</form>

<style>
  .custform { display: grid; grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr)); gap: .6rem 1rem; }
  .custform label:not(:global(.toggle)) { display: flex; flex-direction: column; gap: .2rem; font-size: .85rem; color: var(--muted); }
  .custform .full { grid-column: 1 / -1; }
  .custform textarea { resize: vertical; }
  .custform fieldset { border: 1px solid var(--line); border-radius: var(--radius-sm); display: flex; flex-wrap: wrap; align-items: center; gap: .6rem 1.4rem; padding: .6rem .9rem; }
  .custform legend { font-size: .85rem; color: var(--muted); }
</style>
