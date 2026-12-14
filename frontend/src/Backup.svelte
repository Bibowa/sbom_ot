<script>
  // whole-database backup (download) and restore (upload, after a confirmation)
  import { api, ui } from './api.svelte.js'
  import FilePick from './ui/FilePick.svelte'

  let file = $state(null), busy = $state(false), done = $state(false)
  let confirmDlg = $state()

  async function restore() {
    confirmDlg.close()
    busy = true
    const body = new FormData()
    body.append('file', file)
    try {
      await api('/backup/restore', { method: 'POST', body })
      done = true
      ui.user = await api('/auth/me')  // users come from the backup too: a missing login goes back to the login page
    } finally { busy = false }
  }
</script>

<div class="crumbs">Amministrazione</div>
<h1>Backup</h1>

<div class="card">
  <h2>Esporta</h2>
  <p class="muted">Scarica il database (oggetti, SBOM, triage, dispositivi, documenti, configurazione delle fonti, utenti) in un unico file <code>.zip</code>.
    Non contiene le vulnerabilità scaricate dalle fonti (centinaia di MB): dopo un ripristino le fonti le riscaricano da sole.</p>
  <a class="button primary" href="/api/backup" download>Scarica backup</a>
</div>

<div class="card">
  <h2>Ripristina</h2>
  <p class="muted">Sostituisce <b>tutti</b> i dati attuali con quelli del backup, utenti e password compresi. Se il file non è valido il database resta invariato. Un backup di una versione precedente viene aggiornato automaticamente.</p>
  {#if done}<p class="ok">Ripristino completato.</p>{/if}
  <div class="row">
    <FilePick accept=".zip" disabled={busy} onpick={(f) => { file = f; done = false }} />
    <button class="danger" disabled={!file || busy} onclick={() => confirmDlg.showModal()}>{busy ? 'Ripristino in corso…' : 'Ripristina'}</button>
  </div>
</div>

<dialog bind:this={confirmDlg} class="confirm" aria-labelledby="restore-title">
  <form method="dialog">
    <h2 id="restore-title">Ripristinare il backup?</h2>
    <p class="muted">Tutti i dati attuali saranno sostituiti da <b>{file?.name}</b>. Conviene scaricare prima un backup di quelli attuali.</p>
    <div class="actions">
      <span class="spacer"></span>
      <!-- svelte-ignore a11y_autofocus: inside a modal dialog autofocus is the recommended way to place initial focus -->
      <button value="cancel" autofocus>Annulla</button>
      <button class="danger" type="button" onclick={restore}>Ripristina</button>
    </div>
  </form>
</dialog>
