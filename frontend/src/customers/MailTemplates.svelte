<script>
  // texts of the customer mails: subject, opening and closing are editable, the generated device list is not
  import { api, can, json, when } from '../api.svelte.js'
  let items = $state([]), placeholders = $state([]), key = $state('avviso')
  let f = $state(null)  // draft while editing
  let preview = $state(null), problem = $state(''), busy = $state(false)
  let field, timer, seq = 0  // field: last focused, where a placeholder goes
  let t = $derived(items.find((x) => x.key === key))
  let shown = $derived(f ? preview : t?.preview)

  async function load() { ({ items, placeholders } = await api('/mail-templates')) }
  function edit() { f = { subject: t.subject, opening: t.opening, closing: t.closing }; preview = t.preview; problem = ''; field = null }
  function stop() { clearTimeout(timer); seq++; f = null }
  // plain fetch: a half-typed placeholder is not an error of the page
  function changed() {
    clearTimeout(timer)
    timer = setTimeout(async () => {
      const mine = ++seq
      const r = await fetch(`/api/mail-templates/${key}/preview`, json('POST', f))
      const body = await r.json()
      if (mine !== seq) return
      problem = r.ok ? '' : typeof body.detail === 'string' ? body.detail : 'Testo troppo lungo'
      if (r.ok) preview = body
    }, 300)
  }
  function insert(p) {
    const el = field ?? document.getElementById('tpl-opening')
    el.setRangeText(p, el.selectionStart, el.selectionEnd, 'end')
    el.dispatchEvent(new Event('input', { bubbles: true }))
    el.focus()
  }
  async function save(e) {
    e.preventDefault()
    busy = true
    try { await api(`/mail-templates/${key}`, json('PUT', f)); await load(); stop() } finally { busy = false }
  }
  async function restore() {
    if (!confirm(`Ripristinare il testo originale di «${t.label}»? Le tue modifiche a questo modello andranno perse.`)) return
    await api(`/mail-templates/${key}`, { method: 'DELETE' })
    await load()
  }
  load()
</script>

{#snippet generated()}
  <div class="auto"><span class="muted">Parte generata dall'app (esempio): dispositivi e vulnerabilità</span><pre>{shown.parts.generated}</pre></div>
{/snippet}

<p class="muted">I testi delle email ai clienti. L'elenco di dispositivi e vulnerabilità è sempre generato dall'app; il resto lo decidi tu.
  Le modifiche valgono anche per le bozze non ancora inviate.</p>
<div class="chips cluster">
  {#each items as x (x.key)}<button class:on={key === x.key} aria-pressed={key === x.key} disabled={!!f} title={x.hint} onclick={() => (key = x.key)}>{x.label}{x.modified ? ' ✎' : ''}</button>{/each}
</div>

{#if t}
  <section class="card">
    <div class="row head"><strong>{t.label}</strong>
      <span class="muted">{t.modified ? `modificato da ${t.updated_by}, ${when(t.updated_at)}` : 'testo originale'}</span><span class="spacer"></span>
      {#if !f && can('pso')}
        {#if t.modified}<button class="small link" onclick={restore}>Ripristina originale</button>{/if}
        <button class="small" onclick={edit}>Modifica</button>
      {:else if !can('pso')}<span class="muted">Può modificarlo solo il PSO.</span>{/if}</div>

    {#if f}
      <form onsubmit={save} oninput={changed} onfocusin={(e) => { if (e.target.matches('input, textarea')) field = e.target }}>
        <div class="cluster ph"><span class="muted">Inserisci:</span>
          {#each placeholders as p}<button type="button" class="small" title={p.description} onclick={() => insert(p.key)}>{p.key}</button>{/each}</div>
        <label>Oggetto <input bind:value={f.subject} maxlength="200" required /></label>
        <label>Apertura <textarea id="tpl-opening" bind:value={f.opening} rows="5" maxlength="5000" required></textarea></label>
        {@render generated()}
        <label>Chiusura e firma <textarea bind:value={f.closing} rows="7" maxlength="5000"></textarea></label>
        {#if problem}<p class="err" role="alert">{problem}</p>{/if}
        <details><summary>Anteprima con dati di esempio</summary><p><b>{shown.subject}</b></p><pre>{shown.body}</pre></details>
        <div class="row"><button class="primary" disabled={busy || !!problem}>Salva</button><button type="button" onclick={stop}>Annulla</button></div>
      </form>
    {:else}
      <p><b>{shown.subject}</b></p>
      <pre class="plain">{shown.parts.opening}</pre>
      {@render generated()}
      <pre class="plain">{shown.parts.closing}</pre>
    {/if}
  </section>
{/if}

<style>
  .head { margin-top: 0; }
  form { display: flex; flex-direction: column; gap: .7rem; }
  label { display: flex; flex-direction: column; gap: .2rem; font-size: .85rem; color: var(--muted); }
  textarea { resize: vertical; }
  .ph { --gap: .35rem; }
  .auto { border: 1px dashed var(--line-2); border-radius: var(--radius-sm); padding: .5rem .8rem; margin: .4rem 0; }
  .auto pre, .plain { background: none; border: 0; padding: 0; margin: .3rem 0 0; }
  .plain { margin: .8rem 0; }
</style>
