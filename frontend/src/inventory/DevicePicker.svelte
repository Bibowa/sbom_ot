<script>
  // button + popup to choose a catalog device with a search (the catalog can be long); engine candidates listed first
  import { api } from '../api.svelte.js'
  let { candidates = [], onpick, label = 'Scegli…', disabled = false } = $props()

  let dlg
  let devices = $state(null)
  let q = $state('')
  async function open() {
    q = ''
    dlg.showModal()
    devices ??= await api('/devices')
  }
  function choose(d) { dlg.close(); onpick(d) }

  const text = (d) => `${d.name} ${d.vendor} ${d.model} ${d.uid} ${d.category}`.toLowerCase()
  const LIMIT = 50 // ponytail: client-side filter of the whole catalog, server-side search if it grows to thousands
  let found = $derived.by(() => {
    const words = q.toLowerCase().split(/\s+/).filter(Boolean)
    const ok = (d) => words.every((w) => text(d).includes(w))
    const cand = candidates.filter(ok)
    const rest = (devices ?? []).filter((d) => !candidates.some((c) => c.id === d.id) && ok(d))
    return { cand, rest: rest.slice(0, LIMIT), more: rest.length - LIMIT }
  })
</script>

<button type="button" class="small" onclick={open} {disabled}>{label}</button>

<dialog bind:this={dlg} class="picker" onclick={(e) => e.target === dlg && dlg.close()}>
  <div class="head">
    <!-- svelte-ignore a11y_autofocus -->
    <input type="search" bind:value={q} placeholder="Cerca per nome, produttore, codice, identificativo…" aria-label="Cerca dispositivo" autofocus />
    <button type="button" class="small link" onclick={() => dlg.close()}>Chiudi</button>
  </div>
  <ul>
    {#snippet item(d, reason)}
      <li><button type="button" onclick={() => choose(d)}>
        {#if d.photo_type}<img src={`/api/devices/${d.id}/photo?v=${d.photo_at}`} alt="" loading="lazy" />{:else}<span class="ph"></span>{/if}
        <span><b>{d.name}</b> {#if reason}<span class="pill">{reason}</span>{/if}
          <span class="muted">{[d.vendor, d.model, d.category].filter(Boolean).join(' · ')}</span></span>
        <code>{d.uid}</code>
      </button></li>
    {/snippet}
    {#if found.cand.length}<li class="group">Candidati del motore</li>{#each found.cand as d (d.id)}{@render item(d, d.reason)}{/each}{/if}
    {#if !devices}<li class="muted">Caricamento…</li>
    {:else}
      {#if found.cand.length && found.rest.length}<li class="group">Catalogo</li>{/if}
      {#each found.rest as d (d.id)}{@render item(d)}{/each}
      {#if found.more > 0}<li class="muted">… altri {found.more}: affina la ricerca</li>{/if}
      {#if !found.cand.length && !found.rest.length}<li class="muted">Nessun dispositivo trovato.</li>{/if}
    {/if}
  </ul>
</dialog>

<style>
  .picker { width: min(40rem, 92vw); max-height: 80vh; padding: 0; border: 1px solid var(--line-2); border-radius: 6px; }
  .picker::backdrop { background: rgb(0 0 0 / .35); }
  .head { display: flex; gap: .5rem; padding: .75rem; border-bottom: 1px solid var(--line-2); position: sticky; top: 0; background: var(--bg, #fff); }
  .head input { flex: 1; }
  ul { list-style: none; margin: 0; padding: .25rem 0; }
  li.group { padding: .5rem .75rem .2rem; font-size: .75rem; text-transform: uppercase; color: var(--muted); }
  li.muted { padding: .5rem .75rem; }
  li button { all: unset; box-sizing: border-box; width: 100%; display: grid; grid-template-columns: 2.5rem 1fr auto; gap: .75rem;
    align-items: center; padding: .4rem .75rem; cursor: pointer; }
  li button:hover, li button:focus-visible { background: var(--accent-bg); }
  li button > span:nth-child(2) { display: flex; flex-direction: column; }
  img, .ph { width: 2.5rem; height: 2.5rem; object-fit: contain; border-radius: 3px; background: var(--bg); }
</style>
