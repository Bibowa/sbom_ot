# sbom_ot

SBOM management per macchine e prodotti OT: inventario per prodotto/versione, acquisizione delle CPE,
matching vulnerabilità da NVD, OSV.dev e advisory CSAF (Siemens, Schneider, CERT@VDE…), triage in stile VEX
ed export CycloneDX 1.6.

## Avvio (Docker)

```sh
cp .env.example .env      # imposta POSTGRES_PASSWORD, opzionale NVD_API_KEY
docker compose up --build
```

UI e API su http://127.0.0.1:8000 (documentazione API: `/docs`).

Al primo avvio lo scheduler scarica l'intero NVD (circa 440.000 CVE): servono circa 30 minuti senza `NVD_API_KEY`,
circa 5 con la chiave. Lo stato si segue nella pagina **Fonti**.

> **Aggiornamento dalla prima versione:** lo schema è cambiato e ora è gestito da Alembic.
> Ricrea il database una sola volta con `docker compose down -v`; le migrazioni successive sono automatiche.

## Avvio e aggiornamento automatici (Windows)

I container hanno `restart: unless-stopped`: ripartono da soli ogni volta che parte Docker.
Per far partire Docker Desktop all'accesso: Settings → General → *Start Docker Desktop when you sign in*.

Per aggiornare in automatico (nuovi commit da Git, rebuild, riavvio solo se serve), registra una volta l'attività pianificata:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-auto-update.ps1            # all'accesso + ogni giorno alle 03:00
powershell -ExecutionPolicy Bypass -File scripts\install-auto-update.ps1 -DailyAt 06:30
powershell -ExecutionPolicy Bypass -File scripts\install-auto-update.ps1 -Uninstall
```

`scripts\auto-update.ps1` si può anche lanciare a mano. Cosa fa:
1. attende Docker, avviando Docker Desktop se serve;
2. esegue `git pull --ff-only`, solo se la cartella è un clone con un upstream e senza mai sovrascrivere modifiche locali;
3. esegue `docker compose up -d --build`;
4. la domenica aggiorna l'immagine di Postgres alla patch più recente della versione 17;
5. elimina le immagini vecchie.

Il log è in `scriptsuto-update.log`.

## Avvio e aggiornamento automatici (WSL con Docker Engine)

Se Docker gira dentro WSL (Docker Engine nativo con systemd attivo, non Docker Desktop), dalla distro esegui:

```bash
cd /mnt/c/Users/<utente>/…/sbom_ot
bash scripts/install-auto-update-wsl.sh                 # chiede la password sudo
bash scripts/install-auto-update-wsl.sh --daily 06:30   # orario giornaliero diverso
bash scripts/install-auto-update-wsl.sh --uninstall
```

Cosa installa:
- **Docker**: abilitato all'avvio della distro (`systemctl enable docker`).
- **Timer systemd `sbom-ot-update`**: 2 minuti dopo l'avvio e ogni giorno alle 03:00 esegue `scripts/auto-update.sh`, che fa gli stessi passi della versione Windows. Il servizio gira con il tuo utente e ha accesso al socket Docker solo lui (`SupplementaryGroups=docker`), senza aggiungerti al gruppo `docker`. Se la macchina era spenta all'orario previsto, il recupero avviene al riavvio (`Persistent=true`).
- **Attività Windows "sbom_ot WSL"**: all'accesso avvia la distro e la tiene attiva. Senza, WSL spegne la VM quando è inattiva e i container si fermano. Si può saltare con `--no-windows-task`.

Prova subito e controlla:

```bash
sudo systemctl start sbom-ot-update && tail -n 20 scripts/auto-update.log
systemctl list-timers sbom-ot-update.timer
journalctl -u sbom-ot-update -n 50
```

## Rilasci, aggiornamento e backup

- **Rilascio**: pubblica una release su GitHub con un tag `vX.Y.Z`. Il workflow `.github/workflows/release.yml`
  costruisce l'immagine, esegue i test e la pubblica su `ghcr.io/bibowa/sbom_ot:vX.Y.Z` (e `:latest`).
- **Installazione da release**: dal sorgente della release servono solo `docker-compose.yml`, `.env.example` e
  `scripts/updater.sh`. Crea `.env` da `.env.example` con `SBOM_OT_IMAGE=ghcr.io/bibowa/sbom_ot:vX.Y.Z`, poi `docker compose up -d`.
- **Aggiornamento**: dall'app. Gli amministratori vedono un avviso quando esiste una release più recente; "Aggiorna ora"
  chiede al servizio `updater` (`scripts/updater.sh`, l'unico con accesso a Docker) di salvare un backup in `backups/`,
  scaricare l'immagine e riavviare l'app; se la nuova versione non risponde torna quella precedente.
- **Backup**: *Amministrazione > Backup* scarica l'intero database (`.dump`) e lo ripristina; il ripristino sostituisce
  tutti i dati in un'unica transazione (un file non valido non cambia nulla).

## Sviluppo

Il backend usa solo PostgreSQL: senza `DATABASE_URL` (postgresql+psycopg://…) non parte.

```powershell
# test + rebuild/riavvio dei container se i test passano (lo stesso che esegue l'hook di Claude Code)
powershell -File scripts\ci.ps1          # -Force: anche senza modifiche; -NoDeploy: solo test
Get-Content scripts\ci.log -Tail 30
```

```sh
# backend a mano (PostgreSQL già avviato, es. quello di compose esposto in locale)
cd backend && pip install -r requirements.txt
DATABASE_URL=postgresql+psycopg://sbom_ot:...@localhost/sbom_ot uvicorn app.main:app --reload
TEST_DATABASE_URL=postgresql+psycopg://...@localhost/sbom_ot_test python test_app.py   # CANCELLA quel DB
alembic revision --autogenerate -m "..."   # dopo ogni modifica a app/db/models.py, poi rinomina in 000N_descrizione.py

# frontend (proxy /api -> :8000)
cd frontend && npm install && npm run dev
```

Struttura del backend (`backend/app`):

| Cartella | Contenuto |
|---|---|
| `main.py` | crea l'app FastAPI: migrazioni e scheduler all'avvio, router, UI compilata |
| `config/` | `settings.py`: variabili d'ambiente e costanti; `sources.py`: tipi di fonte, regole sugli indirizzi, insieme fisso delle fonti |
| `db/` | `session.py`: engine e sessioni; `models.py`: modelli ORM; `setup.py`: migrazioni e fonti predefinite; `queries.py`: query condivise |
| `api/` | un router per sezione (`products`, `customers`, `advisories`, `sources`), `schemas.py` per i body delle richieste |
| `services/` | logica usata dalle API: import/export SBOM, scansione, viste di advisory e fonti |
| `feeds/` | download e parsing di ogni formato (NVD, CSAF, OSV, HMS, KEV/EUVD/EPSS); `http.py` gestisce ritmo, backoff e stop |
| `matching/` | funzioni pure: normalizzazione, versioni, CPE, PURL, indice dei prodotti dei produttori |
| `sync/` | mirror locale: `tasks.py` (una sync per tipo), `store.py` (scritture), `runner.py` (esecuzione e gruppi), `scheduler.py` |

## Flusso

1. **Fonti** (pagina dedicata): ogni fonte ha tipo, categoria, indirizzo, intervallo di aggiornamento e un
   interruttore di attivazione.
   - **NVD**: mirror completo, poi aggiornamenti incrementali per data di modifica.
   - **CSAF**: un provider per fonte. Già presenti Siemens, Schneider e, tramite CERT@VDE, Phoenix Contact e WAGO.
     Altri si importano da un aggregatore CSAF.
   - **OSV**: un ecosistema per fonte (PyPI, npm, Debian…). Sono disabilitate di default.

   Lo scheduler, come in Dependency-Track, aggiorna una fonte alla volta quando scade il suo intervallo e copia i
   dati nel database. "Sincronizza ora" forza un aggiornamento.
2. **Vulnerabilità** (pagina dedicata): tutto il mirror, con filtri per categoria, severità, fonte, tipo e testo.
   Il dettaglio mostra descrizione, CVSS, CWE, rimedio del produttore, configurazioni CPE o pacchetti colpiti,
   la stessa vulnerabilità nelle altre fonti e i componenti dell'inventario colpiti.
3. **Prodotti**: crea il prodotto e importa la SBOM di una versione (CycloneDX JSON o SPDX 2.x JSON).
   Per le reti PROFINET: `proneta2cdx.py` di proneta-tools produce una CycloneDX già compatibile
   (il codice d'ordine `proneta:orderNumber` viene letto come *codice ordine*).
4. **CPE**: per ogni componente "suggerisci" propone le CPE
   - dagli advisory CSAF che citano il suo codice d'ordine (fonte del produttore),
   - dal dizionario CPE NVD, ordinate per somiglianza;

   oppure si inserisce a mano.Una CPE base `cpe:2.3:o:vendor:product` riceve la versione del componente.
5. **Scansione**: è locale e immediata, perché usa il mirror delle sole fonti abilitate.
   - NVD: per CPE, valutando gli intervalli di versione.
   - OSV: per PURL e versione.
   - CSAF: per CPE, codice d'ordine o nome.
6. **Triage**: ogni finding passa da `in_triage` ad `affected` / `not_affected` / `fixed` / `false_positive`.
7. **Clienti e notifiche**: ogni oggetto può appartenere a un cliente (contatti, email, contratto di manutenzione cyber e scadenza).
   Quando una sincronizzazione trova vulnerabilità nuove sugli oggetti di un cliente con contratto valido, prepara una
   bozza di email raggruppata per dispositivo, filtrata per severità minima, dispositivi esclusi e triage. Solo il PSO
   (autorizzazione dedicata, da assegnare in Autorizzazioni) la controlla e la invia a mano: dal server SMTP configurato in `.env` (`SMTP_*`) o scaricandola come `.eml` per Outlook.
   Dalla scheda del cliente, "Segnala" prepara la stessa email per un solo dispositivo della linea. I testi fissi (avviso,
   urgente, correzione disponibile, mitigazione, riepilogo) si modificano in *Clienti > Modelli* (solo PSO): oggetto, apertura e chiusura; l'elenco dei
   dispositivi resta generato. Gli originali sono in `backend/app/services/mail_templates.py`.

I rimedi dei produttori sono tradotti in italiano dentro l'app da un piccolo modello locale
(`backend/app/services/translate.py`): OPUS-MT en-it, Helsinki-NLP, licenza CC-BY 4.0. Nessun dato esce dal PC.
   Per chiuderlo serve una giustificazione. L'export CycloneDX include lo stato come `analysis` (VEX).
7. **Diff** tra versioni: componenti aggiunti, rimossi o aggiornati.
