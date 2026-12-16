<script>
  // Wiki: cybersecurity acronyms and terms used by sbom_ot and by the sources it mirrors.
  // [sigla, nome esteso, spiegazione, link facoltativo]
  const SECTIONS = [
    { short: 'Identificatori', title: 'Identificatori delle vulnerabilità e dei prodotti', items: [
      ['CVE', 'Common Vulnerabilities and Exposures',
        'Identificativo univoco di una vulnerabilità pubblica, nel formato CVE-ANNO-NUMERO (es. CVE-2022-0778). Lo assegna una CNA; il programma è gestito da MITRE con fondi CISA. È la "chiave" con cui le fonti si collegano tra loro.',
        'https://www.cve.org'],
      ['CNA', 'CVE Numbering Authority',
        "Organizzazione autorizzata ad assegnare CVE nel proprio ambito: produttori (Siemens, Schneider, Phoenix Contact), CERT (CERT@VDE), piattaforme (GitHub)."],
      ['CWE', 'Common Weakness Enumeration',
        'Catalogo dei tipi di debolezza del software, cioè la causa della vulnerabilità: es. CWE-787 scrittura fuori dai limiti, CWE-79 cross-site scripting, CWE-798 credenziali scritte nel codice.',
        'https://cwe.mitre.org'],
      ['CPE', 'Common Platform Enumeration',
        "Nome strutturato di un prodotto: cpe:2.3:parte:produttore:prodotto:versione:… dove parte è a (applicazione), o (sistema operativo/firmware) o h (hardware). NVD indica per ogni CVE quali CPE e intervalli di versione sono vulnerabili: è il modo principale con cui l'app abbina i componenti di una SBOM."],
      ['PURL', 'Package URL',
        "Identificatore di un pacchetto software in un ecosistema: pkg:tipo/namespace/nome@versione, es. pkg:pypi/jinja2@2.4.1 o pkg:npm/lodash@4.17.20. È il modo con cui l'app abbina i componenti open source alle advisory OSV."],
      ['GHSA', 'GitHub Security Advisory',
        'Identificativo delle advisory del GitHub Advisory Database (es. GHSA-462w-v97r-4m45); spesso ha un CVE come alias.'],
      ['Advisory', 'Bollettino di sicurezza',
        'Documento pubblicato da un produttore o da un CERT che descrive una o più vulnerabilità, i prodotti e le versioni colpite, la gravità e i rimedi (aggiornamento, workaround).'],
    ]},
    { short: 'Fonti', title: 'Fonti e organizzazioni', items: [
      ['NVD', 'National Vulnerability Database',
        'Database del NIST (USA) che arricchisce ogni CVE con punteggio CVSS, CWE e configurazioni CPE vulnerabili. Si scarica con la API 2.0; con una API key gratuita il download è circa 10 volte più veloce.',
        'https://nvd.nist.gov'],
      ['NIST', 'National Institute of Standards and Technology', 'Ente di standardizzazione USA che gestisce NVD.'],
      ['CISA', 'Cybersecurity and Infrastructure Security Agency',
        "Agenzia USA per la sicurezza informatica: finanzia il programma CVE, pubblica il catalogo KEV e le advisory ICS (sigla ICSA-AA-NNN-NN)."],
      ['KEV', 'Known Exploited Vulnerabilities',
        "Catalogo CISA delle CVE con prove di sfruttamento reale. Ogni voce ha la data di inserimento, una scadenza entro cui le agenzie federali USA devono correggere e l'indicazione di uso in campagne ransomware. Una CVE in KEV va trattata per prima.",
        'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
      ['EPSS', 'Exploit Prediction Scoring System',
        "Modello statistico di FIRST che stima la probabilità (0–100%) che una CVE venga sfruttata nei prossimi 30 giorni, aggiornato ogni giorno. Il percentile dice quante CVE hanno un punteggio più basso. Complementare al CVSS: il CVSS misura la gravità, l'EPSS la probabilità.",
        'https://www.first.org/epss'],
      ['FIRST', 'Forum of Incident Response and Security Teams', 'Associazione internazionale dei team di risposta agli incidenti; mantiene CVSS ed EPSS.'],
      ['OSV', 'Open Source Vulnerabilities',
        'Database e formato aperto (Google) delle vulnerabilità dei pacchetti open source, organizzato per ecosistema (PyPI, npm, Maven, Go, Debian…). Indica le versioni colpite in modo preciso per ogni pacchetto.',
        'https://osv.dev'],
      ['CSAF', 'Common Security Advisory Framework',
        "Standard OASIS (versione 2.0) per pubblicare advisory in JSON leggibile dalle macchine. Ogni produttore espone un provider-metadata.json con l'elenco dei documenti; un aggregatore (o lister) raccoglie molti produttori. Usato da Siemens, Schneider, CERT@VDE, BSI, CISA.",
        'https://www.csaf.io'],
      ['Provider / Publisher', 'Ruoli CSAF',
        "Il provider CSAF pubblica i documenti su un proprio dominio; il publisher li pubblica tramite un terzo (es. molti produttori tramite CERT@VDE). Per l'app sono entrambi membri del gruppo CERT@VDE."],
      ['CERT / CSIRT', 'Computer Emergency Response Team / Computer Security Incident Response Team',
        'Team che coordina la gestione di incidenti e vulnerabilità per un paese, un settore o un\'organizzazione (es. CSIRT Italia, CERT-Bund).'],
      ['PSIRT', 'Product Security Incident Response Team',
        "Team interno di un produttore che riceve segnalazioni sui propri prodotti e pubblica le advisory (es. Siemens ProductCERT)."],
      ['CERT@VDE', 'CERT dell\'associazione tedesca VDE',
        "Piattaforma di coordinamento per l'automazione industriale: pubblica in CSAF le advisory di decine di produttori (Phoenix Contact, WAGO, Beckhoff, CODESYS, Weidmüller, Pepperl+Fuchs…).",
        'https://certvde.com'],
      ['BSI', 'Bundesamt für Sicherheit in der Informationstechnik', "Agenzia federale tedesca per la sicurezza informatica; gestisce CERT-Bund e un lister CSAF."],
      ['ACN', 'Agenzia per la Cybersicurezza Nazionale', "Autorità italiana per la cybersicurezza; ospita il CSIRT Italia ed è l'autorità NIS2 nazionale.", 'https://www.acn.gov.it'],
      ['ENISA', 'European Union Agency for Cybersecurity',
        "Agenzia UE per la cybersicurezza; gestisce l'EUVD (European Vulnerability Database) e riceverà le segnalazioni previste dal CRA."],
      ['EUVD', 'European Vulnerability Database',
        "Database europeo delle vulnerabilità gestito da ENISA (previsto dalla NIS2). Ogni voce ha un ID EUVD-AAAA-NNNNN collegato al CVE, con CVSS, EPSS, prodotti e produttori. L'app usa solo il suo dump delle vulnerabilità sfruttate (EU KEV) e mostra il link alla scheda EUVD.",
        'https://euvd.enisa.europa.eu'],
      ['EU KEV', 'EU Known Exploited Vulnerabilities',
        "Elenco ENISA delle vulnerabilità sfruttate attivamente, vista europea. Il dump KEV di ENISA unisce le voci del catalogo CISA KEV a quelle segnalate da ENISA (fonte \"eukev\"): alcune non sono nel catalogo CISA. Il filtro \"Solo KEV\" considera entrambe."],
    ]},
    { short: 'Priorità', title: 'Gravità e priorità', items: [
      ['CVSS', 'Common Vulnerability Scoring System',
        'Punteggio di gravità da 0 a 10 calcolato da un vettore di metriche (es. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H). Fasce: 0 nessuna, 0.1–3.9 bassa (LOW), 4.0–6.9 media (MEDIUM), 7.0–8.9 alta (HIGH), 9.0–10 critica (CRITICAL). Versioni in uso: 3.1 e 4.0.',
        'https://www.first.org/cvss'],
      ['AV / AC / PR / UI', 'Metriche CVSS di sfruttabilità',
        'Attack Vector (N rete, A rete adiacente, L locale, P fisico), Attack Complexity, Privileges Required, User Interaction. In OT un AV:N su un dispositivo non raggiungibile dalla rete esterna pesa meno di quanto dica il punteggio.'],
      ['C / I / A', 'Confidentiality, Integrity, Availability',
        "Gli impatti del CVSS (e la triade della sicurezza). In OT l'Availability, cioè che la macchina continui a funzionare, è spesso il requisito principale."],
      ['SSVC', 'Stakeholder-Specific Vulnerability Categorization',
        'Albero decisionale (CISA/CERT-CC) che porta a quattro decisioni: Track, Track*, Attend, Act; usa sfruttamento in corso, automatizzabilità e impatto sulla missione.'],
      ['N.D.', 'Non disponibile', "Nell'app: la fonte non fornisce una severità per quell'advisory."],
    ]},
    { short: 'SBOM e VEX', title: 'SBOM e VEX', items: [
      ['SBOM', 'Software Bill of Materials',
        "Distinta base del software: l'elenco dei componenti (librerie, firmware, sistemi operativi) di un prodotto con versione e identificatori (CPE, PURL). È la base del matching dell'app ed è richiesta dal CRA."],
      ['CycloneDX', 'Standard SBOM di OWASP', "Formato SBOM/VEX in JSON o XML, quello importato ed esportato dall'app.", 'https://cyclonedx.org'],
      ['SPDX', 'Software Package Data Exchange', 'Formato SBOM della Linux Foundation, standard ISO/IEC 5962.'],
      ['VEX', 'Vulnerability Exploitability eXchange',
        "Dichiarazione del produttore su se un prodotto è davvero colpito da una vulnerabilità presente in un suo componente. Stati tipici: not_affected (con giustificazione), affected, fixed, under_investigation. Evita ai clienti di inseguire falsi positivi."],
      ['Justification', 'Giustificazione VEX',
        'Motivo di un not_affected: es. codice vulnerabile assente, codice non raggiungibile, richiede una configurazione non usata, protetto da una contromisura. L\'app la chiede quando imposti "Non vulnerabile" o "Falso positivo".'],
      ['OWASP', 'Open Worldwide Application Security Project', 'Fondazione no-profit per la sicurezza del software: CycloneDX, Dependency-Track, OWASP Top 10.'],
      ['HBOM / FBOM', 'Hardware / Firmware Bill of Materials', "Varianti della SBOM per l'hardware e per il firmware di un dispositivo."],
    ]},
    { short: 'OT', title: 'OT e automazione industriale', items: [
      ['OT', 'Operational Technology', "Sistemi che controllano processi fisici (macchine, impianti), contrapposti all'IT che gestisce dati. In OT gli aggiornamenti richiedono fermi macchina e validazione, per questo la priorità (KEV, EPSS) conta."],
      ['ICS', 'Industrial Control System', 'Insieme di dispositivi e software di controllo industriale: PLC, HMI, SCADA, DCS.'],
      ['IACS', 'Industrial Automation and Control Systems', 'Il termine usato dalla IEC 62443 per i sistemi di automazione e controllo.'],
      ['PLC', 'Programmable Logic Controller', 'Controllore programmabile che esegue la logica della macchina (es. Siemens S7, WAGO PFC).'],
      ['HMI', 'Human-Machine Interface', 'Pannello operatore o software di supervisione locale.'],
      ['SCADA', 'Supervisory Control And Data Acquisition', 'Sistema di supervisione e acquisizione dati su impianti distribuiti.'],
      ['DCS', 'Distributed Control System', "Sistema di controllo distribuito, tipico dell'industria di processo."],
      ['IEC 62443', 'Serie di norme sulla sicurezza IACS',
        'Riferimento per la sicurezza OT. 62443-4-1: processo di sviluppo sicuro del fornitore (incluse gestione delle vulnerabilità e advisory); 62443-4-2: requisiti tecnici dei componenti; 62443-3-3: requisiti di sistema. SL (Security Level) 1–4 indica la resistenza richiesta.'],
      ['SL', 'Security Level', 'Livello di sicurezza IEC 62443, da 1 (errori casuali) a 4 (attaccanti con molte risorse).'],
    ]},
    { short: 'Normativa', title: 'Normativa europea', items: [
      ['CRA', 'Cyber Resilience Act (Regolamento UE 2024/2847)',
        "Obbliga i produttori di prodotti con elementi digitali a gestire le vulnerabilità per tutto il ciclo di vita, a redigere una SBOM e a segnalare a ENISA/CSIRT le vulnerabilità sfruttate attivamente entro 24 ore. Segnalazioni obbligatorie dall'11 settembre 2026, piena applicazione dall'11 dicembre 2027."],
      ['NIS2', 'Direttiva UE 2022/2555', "Requisiti di sicurezza per i soggetti essenziali e importanti, inclusa la sicurezza della catena di fornitura. In Italia recepita con il D.Lgs. 138/2024."],
      ['Regolamento Macchine', 'Regolamento UE 2023/1230',
        'Sostituisce la Direttiva Macchine dal 20 gennaio 2027 e introduce requisiti di protezione contro la corruzione dei sistemi di comando, anche da attacchi informatici.'],
      ['CVD', 'Coordinated Vulnerability Disclosure', 'Processo con cui chi scopre una vulnerabilità la comunica al produttore, che la corregge prima della pubblicazione. Il CRA la rende obbligatoria.'],
    ]},
    { short: 'Attacchi', title: 'Tipi di vulnerabilità e attacco ricorrenti nelle advisory', items: [
      ['RCE', 'Remote Code Execution', "Un attaccante esegue codice a sua scelta sul dispositivo da remoto: il caso peggiore."],
      ['DoS', 'Denial of Service', 'Il dispositivo o servizio smette di rispondere o si riavvia. In OT può fermare la macchina.'],
      ['EoP / PrivEsc', 'Elevation of Privilege', 'Un utente con pochi permessi ottiene quelli di amministratore.'],
      ['Auth bypass', 'Authentication bypass', "Accesso a funzioni protette senza credenziali valide."],
      ['XSS', 'Cross-Site Scripting', "Iniezione di script in un'interfaccia web (es. il web server di un PLC) eseguiti nel browser dell'utente."],
      ['CSRF', 'Cross-Site Request Forgery', "Una pagina malevola fa compiere al browser dell'utente autenticato azioni non volute."],
      ['SQLi', 'SQL Injection', 'Iniezione di comandi nelle query al database.'],
      ['SSRF', 'Server-Side Request Forgery', 'Il server viene indotto a fare richieste verso indirizzi interni.'],
      ['MitM', 'Man-in-the-Middle', 'Intercettazione o modifica del traffico tra due parti, tipica dei protocolli senza cifratura.'],
      ['Buffer overflow', 'Scrittura oltre i limiti della memoria', 'Classe di difetti (CWE-787, CWE-120) che porta spesso a DoS o RCE.'],
      ['Zero-day', 'Vulnerabilità senza correzione', 'Vulnerabilità sfruttata o nota prima che esista un aggiornamento.'],
      ['PoC / Exploit', 'Proof of Concept / codice di sfruttamento', 'Codice che dimostra o sfrutta la vulnerabilità; la sua disponibilità pubblica alza molto il rischio (e l\'EPSS).'],
    ]},
    { short: 'sbom_ot', title: "Termini usati in sbom_ot", items: [
      ['Finding', 'Corrispondenza', "Un'advisory abbinata a un componente della SBOM di un oggetto (macchina, impianto, software). Si fa il triage impostando lo stato: da valutare, vulnerabile, non vulnerabile o falso positivo (con giustificazione), risolta."],
      ['Matching', 'Abbinamento', "Come un componente viene collegato a un'advisory: cpe (CPE e intervallo di versioni NVD), purl (pacchetto OSV), model (codice d'ordine nei prodotti CSAF), name (nome e versione, ultimo tentativo)."],
      ['Gruppo', 'Fonte con membri', "Fonte che raccoglie molte fonti dello stesso tipo e ne legge l'elenco da sola: CERT@VDE (produttori dell'aggregatore) e OSV (ecosistemi). I membri si attivano singolarmente."],
      ['Watermark', 'Punto di ripresa', "Dove riprende il prossimo download: per NVD la data dell'ultima modifica scaricata, per CSAF la data dell'ultimo documento, per OSV/KEV/EPSS l'ETag del file."],
      ['ETag', 'Entity tag HTTP', "Impronta di un file sul server: se non cambia, l'app non riscarica il file."],
      ['429', 'HTTP Too Many Requests', "Il server chiede di rallentare. L'app dimezza il ritmo delle richieste verso quel sito e lo mostra nello stato della fonte."],
      ['API key', 'Chiave di accesso', 'Credenziale per usare un servizio con limiti più alti (per NVD: 50 richieste ogni 30 secondi invece di 5).'],
    ]},
  ]

  let q = $state('')
  const norm = (t) => t.toLowerCase()
  let shown = $derived(SECTIONS.map((s) => ({
    ...s, items: s.items.filter((i) => !q || norm(i.slice(0, 3).join(' ')).includes(norm(q))),
  })).filter((s) => s.items.length))
  let total = SECTIONS.reduce((n, s) => n + s.items.length, 0)
</script>

<div class="crumbs">Aiuto</div>
<div class="page-head"><h1>Glossario della cybersecurity</h1></div>
<p class="muted">Le sigle che si incontrano nelle fonti, nelle advisory e nelle SBOM, con il significato pratico per
  la gestione delle vulnerabilità dei prodotti OT. {total} voci.</p>

<div class="toolbar">
  <input placeholder="Cerca una sigla o una parola (es. EPSS, firmware, VEX)…" bind:value={q} class="wide" aria-label="Cerca nel glossario" />
  <span class="spacer"></span>
  {#each SECTIONS as s}<button class="small" onclick={() => { q = ''; setTimeout(() => document.getElementById(s.short)?.scrollIntoView({ behavior: 'smooth' })) }}>{s.short}</button>{/each}
</div>

{#each shown as s}
  <section class="card" id={s.short}>
    <h2 style="margin-top:0">{s.title}</h2>
    <dl class="glossary">
      {#each s.items as [term, full, desc, link]}
        <dt>{term}</dt>
        <dd><strong>{full}</strong>
          <span class="muted">{desc}{#if link} <a href={link} target="_blank" rel="noreferrer">{link.replace('https://', '')}</a>{/if}</span></dd>
      {/each}
    </dl>
  </section>
{:else}
  <p class="muted">Nessuna voce trovata per «{q}».</p>
{/each}
