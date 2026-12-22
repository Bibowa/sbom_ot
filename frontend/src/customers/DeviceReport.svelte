<script>
  // report the vulnerabilities of one device of the line: fixed text, which vulnerabilities, preview, send
  import { api, ui } from '../api.svelte.js'
  import Sev from '../ui/Sev.svelte'
  let { customer, device, smtp, templates, onclose } = $props()
  let dlg = $state(), template = $state('avviso'), chosen = $state(null), mail = $state(null), busy = $state(false)
  let sent = false, seq = 0

  let query = $derived(new URLSearchParams({ device: device.key, template, ...(chosen ? { pks: chosen.join(',') } : {}) }))
  async function preview() {
    const mine = ++seq
    const m = await api(`/customers/${customer.id}/report?${query}`)
    if (mine !== seq) return  // a slower earlier answer
    mail = m
    chosen ??= m.chosen  // first time: from the customer's minimum severity up
  }
  function pick(pks) { chosen = pks; preview() }
  async function send(manual) {
    busy = true
    try {
      await api(`/customers/${customer.id}/report?${query}&manual=${manual}`, { method: 'POST' })
      sent = true
      dlg.close()
    } finally { busy = false }
  }
  let ready = $derived(mail?.count && customer.emails.length)
  $effect(() => dlg.showModal())
  preview()
</script>

<dialog bind:this={dlg} onclose={() => onclose(sent)} aria-labelledby="report-title">
  <h2 id="report-title">Segnala {device.vendor} {device.name}</h2>
  <p class="muted">A: {customer.emails.join(', ') || 'nessuna email: aggiungila in anagrafica'}</p>
  <div class="chips cluster">
    {#each templates as t}<button class:on={template === t.key} aria-pressed={template === t.key} title={t.hint} onclick={() => { template = t.key; preview() }}>{t.label}</button>{/each}
  </div>
  {#if mail}
    <fieldset>
      <legend>Vulnerabilità da comunicare ({chosen.length} di {mail.choices.length})
        <button class="link" onclick={() => pick(chosen.length === mail.choices.length ? [] : mail.choices.map((v) => v.pk))}>{chosen.length === mail.choices.length ? 'Nessuna' : 'Tutte'}</button></legend>
      {#each mail.choices as v (v.pk)}
        <label><input type="checkbox" checked={chosen.includes(v.pk)} onchange={(e) => pick(e.target.checked ? [...chosen, v.pk] : chosen.filter((k) => k !== v.pk))} />
          <Sev severity={v.severity} /> <b>{v.id}</b>{#if v.kev}<span class="badge kev">KEV</span>{/if} <span class="muted truncate">{v.title}</span></label>
      {/each}
    </fieldset>
    {#if mail.count}<p><b>{mail.subject}</b></p><pre>{mail.body}</pre>{:else}<p class="muted">Scegli almeno una vulnerabilità.</p>{/if}
  {/if}
  {#if ui.error}<p class="err" role="alert">{ui.error}</p>{/if}
  <div class="row">
    <button onclick={() => dlg.close()}>Annulla</button><span class="spacer"></span>
    {#if ready}
      <button disabled={busy} onclick={() => send(true)} title="Registra nello storico senza spedire">Segna come inviata</button>
      <a class="button" href={`/api/customers/${customer.id}/report/eml?${query}`} download title="Si apre in Outlook, pronta da inviare">Scarica email (.eml)</a>
      {#if smtp}<button class="primary" disabled={busy} onclick={() => send(false)}>{busy ? 'Invio…' : 'Invia al cliente'}</button>{/if}
    {/if}
  </div>
</dialog>

<style>
  dialog { width: min(52rem, 94vw); max-height: 92vh; padding: 1.2rem 1.4rem; }
  h2 { margin-top: 0; }
  fieldset { margin: .8rem 0; max-height: 12rem; overflow-y: auto; border: 1px solid var(--line); border-radius: var(--radius-sm); }
  fieldset label { display: flex; align-items: center; gap: .5rem; padding: .2rem 0; white-space: nowrap; }
  pre { max-height: 20rem; overflow-y: auto; }
</style>
