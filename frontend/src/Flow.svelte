<script>
  import Explainer from './Explainer.svelte'
  import { TRIAGE } from './ui/theme.js'
  import { OPEN } from './api.svelte.js'
  let { section = '' } = $props()
  // #/flow/azioni (link from the findings table) opens on the operator's section
  const jump = (el) => { if (section === 'azioni') el.scrollIntoView() }
  // Help page: how device and firmware vulnerabilities flow through the app, from the SBOM to the VEX export.
  // Static text that mirrors the backend (services/scan.py, cpe_auto.py, devices.py, sync/runner.py): keep it in step.
  const STAGES = [
    { n: 1, title: 'Inventario', href: '#/products', items: [
      'SBOM CycloneDX o SPDX importata in una revisione dell\'oggetto',
      'Scansione PRONETA convertita in SBOM (Strumenti)',
      'Componenti aggiunti a mano'] },
    { n: 2, title: 'Identificazione', items: [
      'Produttore, nome, versione, codice d\'ordine',
      'CPE: assegnata a mano o automaticamente',
      'PURL per i pacchetti software',
      'Collegamento al catalogo Dispositivi'] },
    { n: 3, title: 'Fonti (mirror locale)', href: '#/sources', items: [
      'NVD: CPE e intervalli di versione',
      'OSV: PURL e versioni',
      'Advisory dei produttori (CSAF, HMS)',
      'KEV, EU KEV, EPSS: priorità'] },
    { n: 4, title: 'Abbinamento', items: [
      'Ogni componente confrontato con le advisory delle fonti attive',
      'Ogni corrispondenza nuova diventa un finding «Da valutare»'] },
    { n: 5, title: 'Triage', items: [
      'Decisione per ogni finding, con motivazione',
      'Dashboard, rischio, severità per oggetto'] },
    { n: 6, title: 'Esportazione', items: [
      'SBOM CycloneDX 1.6 con l\'analisi VEX delle decisioni'] },
  ]

  // how the scan matches (services/scan.py and matching/vendor_index.py)
  const RULES = [
    ['CPE', 'NVD', 'base della CPE (produttore:prodotto) + versione negli intervalli vulnerabili', 'versione della CPE, altrimenti quella del componente', true],
    ['PURL', 'OSV', 'pacchetto dell\'ecosistema + versione', 'versione del PURL, altrimenti quella del componente', true],
    ['CPE', 'CSAF / HMS', 'base della CPE presente fra i prodotti dell\'advisory', 'non ancora verificata', false],
    ['Codice d\'ordine', 'CSAF / HMS', 'codice d\'ordine del produttore (anche con caratteri jolly)', 'non ancora verificata', false],
    ['Nome', 'CSAF / HMS', 'nome contenuto nel prodotto, solo se mancano CPE e codice', 'non ancora verificata', false],
  ]

  // the same rules as a flowchart: one lane per source family, every hit ends in the same check
  const LANES = [
    ['Produttori (CSAF, HMS)', ['CPE uguale?', 'oppure codice d\'ordine?', 'oppure nome (se mancano CPE e codice)'], false],
    ['NVD', ['Base CPE uguale? (hardware → anche _firmware)', 'Versione nell\'intervallo?'], true],
    ['OSV', ['PURL → stesso pacchetto?', 'Versione nell\'elenco o nell\'intervallo?'], true],
  ]

  // per status: meaning, when to choose it, what the operator does next
  const ACTIONS = [
    ['in_triage', 'Nessuno ha ancora deciso. È lo stato iniziale, assegnato dall\'app.',
      'Non si sceglie: si lascia finché mancano le informazioni per decidere.',
      'Apri la vulnerabilità e confronta prodotto e versione installata con quelli indicati come colpiti.'],
    ['affected', 'Confermato: il componente installato è colpito.',
      'Prodotto e versione corrispondono e la funzione vulnerabile è presente o in uso.',
      'Pianifica il rimedio: aggiornamento del firmware o mitigazione (segmentazione di rete, servizio disattivato). Annotalo nella giustificazione.'],
    ['not_affected', 'Il prodotto è quello giusto, ma la vulnerabilità non lo colpisce.',
      'La versione installata è già corretta, oppure la funzione vulnerabile è assente, disattivata o non raggiungibile.',
      'Scrivi il motivo, ad esempio: «web server disattivato nel progetto». Obbligatorio.'],
    ['fixed', 'Il componente era colpito e il rimedio è stato applicato.',
      'Dopo avere installato l\'aggiornamento e averlo verificato sull\'impianto.',
      'Aggiorna la versione del componente e annota data e intervento nella giustificazione.'],
    ['false_positive', 'L\'abbinamento è sbagliato: la vulnerabilità riguarda un altro prodotto.',
      'Nome, codice d\'ordine o CPE hanno agganciato un prodotto diverso.',
      'Scrivi perché non è lo stesso prodotto (obbligatorio) e correggi la CPE o il codice del componente, così l\'errore non si ripete.'],
  ]
</script>

<div class="crumbs">Aiuto</div>
<div class="page-head"><h1>Come vengono gestite le vulnerabilità</h1></div>
<p class="muted">Il percorso di un dispositivo e del suo firmware: dalla SBOM all'abbinamento con le fonti, fino al triage e all'esportazione VEX.</p>

<h2>In breve</h2>
<Explainer />

<h2>Il flusso</h2>
<ol class="flow">
  {#each STAGES as s, i}
    <li class="stage">
      <div class="stage-head"><span class="num">{s.n}</span>
        {#if s.href}<a href={s.href}>{s.title}</a>{:else}<b>{s.title}</b>{/if}</div>
      <ul>{#each s.items as it}<li>{it}</li>{/each}</ul>
    </li>
    {#if i < STAGES.length - 1}<li class="arrow" aria-hidden="true">→</li>{/if}
  {/each}
</ol>
<div class="loop">
  <span class="loop-mark" aria-hidden="true">↻</span>
  <div><b>Ciclo automatico.</b> Ogni fonte si aggiorna secondo il suo intervallo. Dopo ogni aggiornamento l'app riesegue
    l'abbinamento sull'<b>ultima revisione</b> di ogni oggetto: le nuove vulnerabilità pubblicate compaiono come finding
    senza reimportare nulla. Le decisioni di triage già prese restano.</div>
</div>

<h2>Dispositivo e firmware</h2>
<div class="grid2">
  <section class="card">
    <h3>Come sono rappresentati nella SBOM</h3>
    <div class="tree">
      <div class="node dev"><span class="tag" style:--h="205">device</span> <b>CPU 1516-3 PN/DP</b>
        <div class="muted">codice d'ordine 6ES7 516-3AN02-0AB0 · CPE dell'hardware o del firmware</div></div>
      <div class="children">
        <div class="node"><span class="tag" style:--h="172">firmware</span> <b>CPU 1516-3 PN/DP firmware</b>
          <div class="muted">versione V2.9.4: è la versione che decide se è vulnerabile</div></div>
        <div class="node"><span class="tag" style:--h="238">device</span> <b>Moduli negli slot</b>
          <div class="muted">ognuno col proprio codice d'ordine</div></div>
      </div>
    </div>
    <p class="muted">La conversione PRONETA crea proprio questa struttura: un componente per dispositivo (identificato dal MAC),
      con il firmware e i moduli annidati. Ogni componente viene abbinato e ha i propri finding.</p>
  </section>

  <section class="card">
    <h3>Perché conta la CPE del firmware</h3>
    <div class="cpe"><code>cpe:2.3:<mark class="o">o</mark>:siemens:simatic_s7-1500_cpu_firmware:<mark class="v">2.9.4</mark>:*:…</code></div>
    <ul class="plain-list">
      <li><mark class="o">o</mark> firmware / sistema operativo, <code>h</code> hardware: NVD registra quasi sempre le vulnerabilità sul
        <b>firmware</b>. Per questo l'assegnazione automatica, a parità di nome, preferisce la CPE <code>o</code>.</li>
      <li>Se un componente ha la CPE hardware (<code>h:siemens:scalance_xb208</code>), l'abbinamento la cerca anche come firmware
        (<code>o:siemens:scalance_xb208_firmware</code>) con la stessa versione.</li>
      <li><mark class="v">versione</mark>: segue la versione del componente. Confrontata con gli intervalli vulnerabili di NVD,
        decide se il finding nasce.</li>
      <li>Il <a href="#/devices">catalogo Dispositivi</a> conserva la CPE <b>senza versione</b>: il dispositivo è lo stesso in tutti gli
        oggetti, il firmware cambia da impianto a impianto.</li>
    </ul>
  </section>
</div>

<div class="grid2">
  <section class="card">
    <h3>Assegnazione automatica della CPE</h3>
    <ol class="steps">
      <li><b>Advisory dei produttori</b> che citano il codice d'ordine del componente: la fonte più affidabile.</li>
      <li><b>CPE vulnerabili nel mirror NVD</b>, confrontate per nome e produttore: solo prodotti che hanno CVE.</li>
      <li><b>Dizionario CPE di NVD</b> online, se richiesto.</li>
    </ol>
    <p class="muted">La CPE viene assegnata solo se il candidato migliore è inequivocabile; altrimenti i candidati tornano all'operatore.</p>
  </section>
  <section class="card">
    <h3>Collegamento al catalogo Dispositivi</h3>
    <ol class="steps">
      <li><b>Codice</b>: stesso codice d'ordine o identificativo → collegato (più di uno → da rivedere).</li>
      <li><b>Nome</b> uguale senza conflitto di produttore → collegato.</li>
      <li><b>Nome simile</b> → <span class="pill queue">da rivedere</span>, con i candidati.</li>
      <li>Nessuno → <span class="pill run">nuovo</span>: un dispositivo da creare.</li>
    </ol>
    <p class="muted">Un collegamento già deciso (automatico, manuale o ignorato) non viene più toccato dal motore. Vedi <a href="#/devices/review">Dispositivi da rivedere</a>.</p>
  </section>
</div>

<h2>Schema dell'abbinamento</h2>
<div class="chart">
  <div class="box">Ogni componente della revisione</div>
  <div class="down" aria-hidden="true">↓</div>
  <div class="lanes">
    {#each LANES as [title, steps, checked]}
      <div class="stage">
        <div class="stage-head"><b>{title}</b></div>
        {#each steps as st, i}
          {#if i}<div class="down sm" aria-hidden="true">↓</div>{/if}
          <div class="q">{st}</div>
        {/each}
        <div class="down sm" aria-hidden="true">↓</div>
        <span class="pill" class:ok={checked} class:queue={!checked}>{checked ? 'versione verificata' : 'versione da triage'}</span>
      </div>
    {/each}
  </div>
  <div class="down" aria-hidden="true">↓ sì</div>
  <div class="box">Coppia componente + advisory già presente?</div>
  <div class="split">
    <div><div class="down" aria-hidden="true">↓ sì</div><div class="box muted">Ignorata (resta la decisione presa)</div></div>
    <div><div class="down" aria-hidden="true">↓ no</div><div class="box">Nuovo finding <span class="pill queue">Da valutare</span></div></div>
  </div>
</div>
<p class="muted">Versione sconosciuta = corrisponde (decide il triage). Ordine delle versioni: numeri come numeri, lettere prima della fine
  (<code>1.0rc1 &lt; 1.0 &lt; 1.0.1</code>).</p>

<h2>Regole di abbinamento</h2>
<div class="table-wrap">
<table>
  <thead><tr><th>Dal componente</th><th>Fonte</th><th>Corrispondenza</th><th>Versione</th></tr></thead>
  <tbody>
  {#each RULES as [by, src, what, ver, checked]}
    <tr><td><b>{by}</b></td><td>{src}</td><td>{what}</td>
      <td><span class="pill" class:ok={checked} class:queue={!checked}>{checked ? 'verificata' : 'da triage'}</span> <span class="muted">{ver}</span></td></tr>
  {/each}
  </tbody>
</table>
</div>
<p class="muted">Le advisory dei produttori non riportano ancora gli intervalli di versione in forma confrontabile: ogni loro corrispondenza
  va valutata nel triage confrontando il firmware installato con quello indicato come corretto.</p>

<h2 {@attach jump}>Le azioni dell'operatore</h2>
<p>L'app trova le corrispondenze, ma <b>la decisione spetta all'operatore</b>. Per ogni vulnerabilità collegata a un componente:</p>
<ol class="steps">
  <li><b>Apri</b> l'oggetto o il componente: la tabella delle vulnerabilità è già ordinata per priorità.</li>
  <li><b>Leggi</b> i dettagli cliccando sulla vulnerabilità: prodotti colpiti, versioni, rimedio del produttore.</li>
  <li><b>Confronta</b> con ciò che è davvero installato: modello, versione del firmware, funzioni in uso.</li>
  <li><b>Scegli lo stato</b> e scrivi la giustificazione nella stessa riga. Il salvataggio è immediato; se la giustificazione
    è obbligatoria, lo stato viene salvato solo dopo averla scritta.</li>
</ol>
<div class="table-wrap">
<table class="actions">
  <thead><tr><th>Stato</th><th>Significato</th><th>Quando sceglierlo</th><th>Cosa fare</th><th>Conta nel rischio</th></tr></thead>
  <tbody>
  {#each ACTIONS as [key, what, when, action]}
    <tr><td><span class="pill {TRIAGE[key][1]}">{TRIAGE[key][0]}</span></td><td>{what}</td><td>{when}</td><td>{action}</td>
      <td>{OPEN.includes(key) ? 'Sì, aperta' : 'No, chiusa'}</td></tr>
  {/each}
  </tbody>
</table>
</div>
<ul class="plain-list">
  <li><b>Colori</b>: sabbia = da fare, rosa = problema confermato, verde = chiusa, grigio = abbinamento sbagliato.</li>
  <li><b>Si può cambiare idea</b>: lo stato è sempre modificabile. Tornando a «Da valutare» o «Vulnerabile» la vulnerabilità si riapre.</li>
  <li><b>Dopo un aggiornamento del firmware</b>: cambiando la versione del componente l'abbinamento viene rieseguito. Le vulnerabilità
    «Da valutare» che non corrispondono più vengono tolte; quelle «Vulnerabile» restano, e va impostato «Risolta» a mano.</li>
  <li><b>Nuova revisione della SBOM</b>: i suoi componenti partono da «Da valutare»; le decisioni restano nella revisione in cui sono state prese.</li>
  <li><b>Priorità</b>: severità e CVSS dicono quanto è grave; <span class="badge kev">KEV</span> <span class="badge eukev">EU KEV</span> ed EPSS
    dicono se è sfruttata o probabile che lo sia.</li>
  <li><b>Esportazione</b>: la SBOM CycloneDX 1.6 esportata contiene le decisioni come analisi VEX, da consegnare al cliente.</li>
</ul>

<style>
  h3 { margin: 0 0 .6rem; font-size: 1rem; }
  .flow { display: flex; flex-wrap: wrap; align-items: stretch; gap: var(--s2); list-style: none; margin: .5rem 0 var(--s3); padding: 0; }
  .stage { flex: 1 1 11rem; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: var(--s3); }
  .stage-head { display: flex; align-items: center; gap: .5rem; margin-bottom: .4rem; }
  .num { display: inline-grid; place-items: center; width: 1.5rem; height: 1.5rem; border-radius: var(--radius-sm);
    background: var(--panel-2); border: 1px solid var(--line-2); font-weight: 700; font-size: .8rem; }
  .stage ul { margin: 0; padding-left: 1rem; color: var(--ink-2); font-size: .85rem; }
  .stage li + li { margin-top: .2rem; }
  .flow > .arrow { align-self: center; color: var(--muted); font-size: 1.2rem; }
  @media (max-width: 860px) { .flow > .arrow { display: none; } }
  .loop { display: flex; gap: var(--s3); align-items: flex-start; background: var(--panel); border: 1px dashed var(--line-2);
    border-radius: var(--radius); padding: var(--s3) var(--s4); color: var(--ink-2); }
  .loop-mark { font-size: 1.4rem; line-height: 1; color: var(--muted); }

  .tree .node { background: var(--panel-2); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: .5rem .7rem; }
  .tree .children { margin: .4rem 0 0 1.2rem; padding-left: .9rem; border-left: 2px solid var(--line-2); display: flex; flex-direction: column; gap: .4rem; }
  .cpe { background: var(--head); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: .5rem .7rem; overflow-x: auto; margin-bottom: .6rem; }
  .cpe code { background: none; border: 0; padding: 0; white-space: nowrap; }
  mark { background: none; font-weight: 700; padding: 0 .1rem; }
  mark.o { color: var(--ok); }
  mark.v { color: var(--warn); }
  .plain-list { padding-left: 1.1rem; color: var(--ink-2); }
  .plain-list li + li, .steps li + li { margin-top: .35rem; }
  .steps { padding-left: 1.2rem; margin: 0 0 .6rem; }

  .chart { display: flex; flex-direction: column; align-items: center; gap: .3rem; margin: .5rem 0 var(--s2); }
  .chart .box { background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: .5rem .9rem; text-align: center; }
  .chart .down { color: var(--muted); text-align: center; font-size: .85rem; }
  .chart .down.sm { font-size: .75rem; line-height: 1; margin: .15rem 0; }
  .lanes { display: grid; grid-template-columns: repeat(auto-fit, minmax(13rem, 1fr)); gap: var(--s2); width: 100%; }
  .lanes .stage { display: flex; flex-direction: column; align-items: center; text-align: center; }
  .q { background: var(--panel-2); border: 1px solid var(--line-2); border-radius: var(--radius-sm); padding: .35rem .6rem; font-size: .85rem; width: 100%; }
  .split { display: flex; gap: var(--s4); justify-content: center; }

  .actions td { vertical-align: top; min-width: 8rem; }
</style>
