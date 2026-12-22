<script>
  // remedies of an advisory: those of the component it was opened from first, else all of them
  import { safeUrl } from '../api.svelte.js'
  import { tr } from '../translate.svelte.js'
  import TranslationNote from '../ui/TranslationNote.svelte'
  let { a } = $props()
  let full = $state(false), others = $state(false)  // closed blocks are translated only when opened
  const fc = $derived(a.for_component)
  const CAT = { vendor_fix: 'Correzione del produttore', mitigation: 'Mitigazione', workaround: 'Soluzione temporanea',
    none_available: 'Nessuna correzione disponibile', no_fix_planned: 'Nessuna correzione prevista', '': 'Rimedio' }
</script>

{#snippet remedies(list)}
  {#each list as r}<div class="rem"><b>{CAT[r.cat] ?? r.cat}</b>{#if r.cves?.length} <span class="muted">({r.cves.join(', ')})</span>{/if}
    {#if r.text}<pre>{tr(r.text)}</pre>{/if}{#if r.url}<a href={safeUrl(r.url)} target="_blank" rel="noreferrer">{r.url}</a>{/if}</div>{/each}
{/snippet}
{#if fc}
  <h2>Rimedio per {fc.component}</h2>
  <section class="card mine">
    {#if fc.remedies.length}<TranslationNote />{/if}
    {#if fc.fix}<p>Versione senza la vulnerabilità: <b>{fc.fix.inclusive ? '' : 'successiva a '}{fc.fix.version}</b>{fc.fix.inclusive ? ' o successiva' : ''}.</p>{/if}
    {#if fc.remedies.some((r) => !r.general)}{@render remedies(fc.remedies.filter((r) => !r.general))}
    {:else if !fc.fix}<p class="muted">L'advisory non indica un rimedio specifico per questo prodotto.</p>{/if}
    {#if fc.remedies.some((r) => r.general)}<details bind:open={full}><summary>Testo completo dell'advisory, non filtrato per prodotto:
      cerca la riga del modello</summary>{#if full}<pre>{tr(a.remediation)}</pre>{/if}</details>{/if}
  </section>
  {#if fc.others.length}<details class="card" bind:open={others}><summary>Rimedi per altri prodotti dell'advisory ({fc.others.length})</summary>
    {#if others}<TranslationNote />{@render remedies(fc.others)}{/if}</details>{/if}
{:else if a.remediations?.length}<h2>Rimedi indicati dal produttore</h2><TranslationNote />{@render remedies(a.remediations)}
{:else if a.remediation}<h2>Rimedio indicato dal produttore</h2><TranslationNote /><pre>{tr(a.remediation)}</pre>{/if}

<style>
  .mine { border-left: 3px solid var(--ok); }
  .rem { margin: .4rem 0 .8rem; }
</style>
