<script>
  // Animated, plain-language walk through the vulnerability flow (help page). Pure CSS transitions driven by `step`.
  const STEPS = [
    ['La distinta dell\'impianto', 'Ogni oggetto ha la sua SBOM: l\'elenco dei componenti che contiene, come una distinta base.'],
    ['La carta d\'identità', 'Di ogni componente l\'app conosce produttore, modello e versione del firmware.'],
    ['I bollettini di sicurezza', 'L\'app tiene una copia aggiornata delle vulnerabilità pubblicate da NVD, OSV e dai produttori.'],
    ['Il confronto', 'Per ogni bollettino si chiede: è lo stesso prodotto? La versione installata è tra quelle colpite?'],
    ['L\'avviso', 'Se la risposta è sì nasce un «finding»: un avviso che qualcuno deve valutare.'],
    ['La decisione', 'Una persona decide: vulnerabile (serve un rimedio), non vulnerabile, falso positivo o risolto.'],
    ['La consegna', 'Le decisioni finiscono nella SBOM esportata (VEX), pronta da consegnare al cliente.'],
    ['Il ciclo continua', 'Quando escono nuovi bollettini il confronto si ripete da solo: le decisioni già prese restano.'],
  ]
  const DUR = 6000

  let step = $state(0)
  let playing = $state(!matchMedia('(prefers-reduced-motion: reduce)').matches)

  $effect(() => {
    if (!playing) return
    const t = setInterval(() => (step = (step + 1) % STEPS.length), DUR)
    return () => clearInterval(t)
  })

  function go(n) { step = (n + STEPS.length) % STEPS.length; playing = false }
  // token position (left %, top px) per step: SBOM -> sources -> findings
  const POS = [null, [22, 24], [22, 24], [38, 70], [72, 70], [72, 70], [72, 70], [72, 70]]
</script>

<section class="card explainer">
  <div class="scene" aria-hidden="true">
    <div class="col a">
      <div class="col-title">SBOM dell'oggetto</div>
      <div class="row" class:hl={step >= 1}>PLC · firmware 4.2</div>
      <div class="row">Switch · firmware 6.1</div>
      <div class="row">Pannello HMI · v17</div>
      <div class="id" class:on={step === 1 || step === 2}>
        <div>Produttore: <b>Siemens</b></div><div>Modello: <b>S7-1200</b></div><div>Versione: <b>4.2</b></div>
      </div>
    </div>

    <div class="col b" class:on={step >= 2}>
      <div class="col-title">Bollettini di sicurezza</div>
      {#each [['NVD', false], ['Produttore', true], ['OSV', null]] as [name, hit], i}
        <div class="src" class:hit={step === 3 && hit} class:miss={step === 3 && hit === false}>
          <b>{name}</b>
          {#if step === 3}
            <span class="checks" style:--d="{i * 0.6}s">
              {#if hit === null}<span class="no">non riguarda il PLC</span>
              {:else}<span>prodotto ✓</span> <span class={hit ? 'yes' : 'no'}>versione {hit ? '✓' : '✗'}</span>{/if}
            </span>
          {/if}
        </div>
      {/each}
    </div>

    <div class="col c">
      <div class="col-title">Avvisi</div>
      <div class="finding" class:on={step >= 4}>
        <div><b>Vulnerabilità</b> <span class="muted">(esempio)</span></div>
        <div class="muted">PLC · firmware 4.2</div>
        {#if step === 4}<span class="pill queue">Da valutare</span>
        {:else if step >= 5}<span class="pill err">Vulnerabile → aggiornare il firmware</span>{/if}
      </div>
      <div class="doc" class:on={step >= 6}>📄 SBOM + decisioni (VEX)</div>
    </div>

    {#if POS[step]}
      <div class="token" style:left="{POS[step][0]}%" style:top="{POS[step][1]}px">PLC 4.2</div>
    {/if}
    <div class="loop" class:on={step === 7}>↻</div>
  </div>

  <div class="caption" aria-live="polite">
    <span class="num">{step + 1}</span>
    <div><b>{STEPS[step][0]}</b><div>{STEPS[step][1]}</div></div>
  </div>

  <div class="controls">
    <button type="button" onclick={() => go(step - 1)} aria-label="Passo precedente">◀</button>
    <button type="button" onclick={() => (playing = !playing)}>{playing ? '❚❚ Pausa' : '▶ Riproduci'}</button>
    <button type="button" onclick={() => go(step + 1)} aria-label="Passo successivo">▶</button>
    <div class="dots">
      {#each STEPS as s, i}
        <button type="button" class="dot" class:cur={i === step} onclick={() => go(i)} aria-label="Passo {i + 1}: {s[0]}"></button>
      {/each}
    </div>
  </div>
  {#key step}{#if playing}<div class="bar" style:--dur="{DUR}ms"></div>{/if}{/key}
</section>

<style>
  .explainer { position: relative; overflow: hidden; }
  .scene { position: relative; display: grid; grid-template-columns: 1fr 1fr 1fr; gap: var(--s4); min-height: 16rem; }
  .col { display: flex; flex-direction: column; gap: .4rem; transition: opacity .6s; }
  .col.b:not(.on) { opacity: .15; }
  .col-title { font-size: .75rem; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }
  .row, .src, .finding, .doc, .id { background: var(--panel-2); border: 1px solid var(--line); border-radius: var(--radius-sm);
    padding: .45rem .6rem; font-size: .85rem; transition: all .6s; }
  .row.hl { border-color: var(--accent); box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 30%, transparent); }
  .id { opacity: 0; transform: translateY(-.4rem); font-size: .8rem; }
  .id.on { opacity: 1; transform: none; }
  .src { display: flex; flex-direction: column; gap: .2rem; }
  .src.hit { border-color: var(--err); }
  .src.miss { opacity: .55; }
  .checks { font-size: .8rem; opacity: 0; animation: show .5s forwards; animation-delay: calc(var(--d) + 1s); }
  .yes { color: var(--err); font-weight: 700; }
  .no { color: var(--muted); }
  .finding, .doc { opacity: 0; transform: scale(.9); display: flex; flex-direction: column; gap: .3rem; align-items: flex-start; }
  .finding.on, .doc.on { opacity: 1; transform: none; }
  .token { position: absolute; padding: .25rem .6rem; border-radius: 999px; font-size: .75rem; font-weight: 700;
    background: var(--accent); color: var(--on-accent); transition: left 1.2s ease-in-out, top 1.2s ease-in-out;
    box-shadow: 0 2px 8px rgba(0,0,0,.3); pointer-events: none; }
  .loop { position: absolute; right: 1rem; bottom: .5rem; font-size: 2.5rem; color: var(--muted); opacity: 0; transition: opacity .6s; }
  .loop.on { opacity: 1; animation: spin 2s linear infinite; }
  .caption { display: flex; gap: var(--s3); align-items: flex-start; margin-top: var(--s3); min-height: 3.2rem; }
  .num { display: inline-grid; place-items: center; flex: none; width: 1.8rem; height: 1.8rem; border-radius: var(--radius-sm);
    background: var(--panel-2); border: 1px solid var(--line-2); font-weight: 700; }
  .controls { display: flex; align-items: center; gap: .4rem; margin-top: var(--s3); flex-wrap: wrap; }
  .dots { display: flex; gap: .35rem; margin-left: auto; }
  .dot { width: .7rem; height: .7rem; padding: 0; border-radius: 50%; min-height: 0; background: var(--line-2); border: 0; }
  .dot.cur { background: var(--accent); }
  .bar { position: absolute; left: 0; bottom: 0; height: 3px; background: var(--accent); animation: grow var(--dur) linear forwards; }
  @keyframes grow { from { width: 0 } to { width: 100% } }
  @keyframes show { to { opacity: 1 } }
  @keyframes spin { to { transform: rotate(360deg) } }
  @media (max-width: 700px) { .scene { grid-template-columns: 1fr; } .token { display: none; } }
  @media (prefers-reduced-motion: reduce) { * { transition: none !important; animation: none !important; } .checks { opacity: 1; } }
</style>
