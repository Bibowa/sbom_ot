<script>
  // layout as in Dependency-Track: sections in a left sidebar, administration grouped apart
  import { api, json, ui, loadNotifications } from './api.svelte.js'
  import Login from './Login.svelte'
  import Users from './Users.svelte'
  import Permissions from './Permissions.svelte'
  import Backup from './Backup.svelte'
  import Dashboard from './Dashboard.svelte'
  import Products from './Products.svelte'
  import Product from './Product.svelte'
  import Component from './Component.svelte'
  import AddComponent from './AddComponent.svelte'
  import CpeAuto from './CpeAuto.svelte'
  import Advisories from './Advisories.svelte'
  import Advisory from './Advisory.svelte'
  import Sources from './Sources.svelte'
  import Source from './Source.svelte'
  import Glossary from './Glossary.svelte'
  import Flow from './Flow.svelte'
  import Documents from './Documents.svelte'
  import Tools from './Tools.svelte'
  import Devices from './Devices.svelte'
  import Device from './Device.svelte'
  import Customers from './Customers.svelte'
  import Customer from './Customer.svelte'
  import Icon from './Icon.svelte'

  // hash routes: #/dashboard  #/products  #/product/<id>[/<release id>]  #/component/<id>  #/add-component/<release id>
  // #/cpe-auto/<release id>  #/devices[/review]  #/device/<id>[/edit]  #/advisories  #/advisory/<pk>[/<component id to go back to>]  #/customers[/notifications|/templates]  #/customer/<id>  #/sources  #/source/<id>  #/documents  #/users  #/permissions  #/backup  #/tools  #/flow[/azioni]  #/glossary
  let hash = $state(location.hash)
  window.addEventListener('hashchange', () => { hash = location.hash; ui.error = '' })
  let route = $derived((hash.slice(2) || 'dashboard').split('/'))

  const NAV = [
    { title: '', items: [{ href: 'dashboard', label: 'Dashboard', icon: 'dashboard', routes: ['dashboard'] }] },
    { title: 'Portafoglio', items: [
      { href: 'products', label: 'Oggetti', icon: 'objects', routes: ['products', 'product', 'component', 'add-component', 'cpe-auto'] },
      { href: 'customers', label: 'Clienti', icon: 'customers', routes: ['customers', 'customer'] },
      { href: 'devices', label: 'Dispositivi', icon: 'devices', routes: ['devices', 'device'] },
      { href: 'advisories', label: 'Vulnerabilità', icon: 'vulns', routes: ['advisories', 'advisory'] },
    ] },
    { title: 'Strumenti', items: [{ href: 'tools', label: 'PRONETA → SBOM', icon: 'tools', routes: ['tools'] }] },
    { title: 'Amministrazione', items: [
      { href: 'sources', label: 'Fonti', icon: 'sources', routes: ['sources', 'source'], perm: 'sources' },
      { href: 'documents', label: 'Documenti', icon: 'documents', routes: ['documents'], perm: 'documents' },
      { href: 'users', label: 'Utenti', icon: 'users', routes: ['users'], perm: 'users' },
      { href: 'permissions', label: 'Autorizzazioni', icon: 'key', routes: ['permissions'], perm: 'users' },
      { href: 'backup', label: 'Backup', icon: 'backup', routes: ['backup'], perm: 'users' },
    ] },
    { title: 'Aiuto', items: [{ href: 'flow', label: 'Come funziona', icon: 'flow', routes: ['flow'] },
      { href: 'glossary', label: 'Glossario', icon: 'help', routes: ['glossary'] }] },
  ]
  // pages a user without the permission does not see (the API refuses their writes anyway)
  const can = (it) => !it.perm || ui.user.permissions.includes(it.perm)
  let allowed = $derived(NAV.flatMap((g) => g.items).filter((it) => it.routes.includes(route[0])).every(can))

  api('/auth/me').then((u) => (ui.user = u), () => (ui.error = ''))  // a 401 sets ui.user = null: login page, no error on first visit
  $effect(() => { if (ui.user) loadNotifications().catch(() => {}) })
  let confirmOut = $state()
  // running version; admins also hear about a newer GitHub release (the backend checks every 6 h)
  let version = $state(null)
  $effect(() => { if (ui.user) api('/version').then((v) => { version = v; if (v.updater?.state === 'running') follow(v.latest) }, () => {}) })

  // "Aggiorna ora": the updater replaces the app container; poll with plain fetch (the app is down for a while)
  // and reload once the new version answers
  let updateDlg = $state(), updating = $state(false)
  async function startUpdate() {
    updateDlg.close()
    version = await api('/version/update', { method: 'POST' })
    follow(version.latest)
  }
  function follow(target) {
    updating = true
    const t = setInterval(async () => {
      try {
        const v = await (await fetch('/api/version')).json()
        if (v.current === target) { clearInterval(t); location.reload() }
        version = v
        if (v.updater?.state === 'failed') { clearInterval(t); updating = false }
      } catch {}  // restarting: keep trying
    }, 3000)
  }
  let pwDlg = $state(), pwDone = $state(false)
  function openPassword(e) { e.preventDefault(); ui.error = ''; pwDone = false; pwDlg.showModal() }
  async function changePassword(e) {
    e.preventDefault()
    const f = e.target
    if (f.new.value !== f.again.value) { ui.error = 'Le due password nuove non coincidono'; return }
    await api('/auth/password', json('PUT', { old: f.old.value, new: f.new.value }))
    f.reset()
    pwDone = true
  }
  async function logout() {
    await api('/auth/logout', { method: 'POST' })
    ui.user = null
  }
</script>

{#if ui.user === null}
  <Login />
{:else if ui.user}
<div class="shell">
  <nav class="sidebar" aria-label="Sezioni" ondragstart={(e) => e.preventDefault()}>
    <a class="brand" href="#/dashboard"><span class="mark"><Icon name="vulns" /></span>sbom_ot</a>
    {#each NAV.filter((g) => g.items.some(can)) as g}
      {#if g.title}<div class="group">{g.title}</div>{/if}
      {#each g.items.filter(can) as it}
        <a href={`#/${it.href}`} class:active={it.routes.includes(route[0])} aria-current={it.routes.includes(route[0]) ? 'page' : undefined}>
          <Icon name={it.icon} />{it.label}
          {#if it.href === 'customers' && ui.drafts}<span class="pill queue" title="Notifiche da inviare">{ui.drafts}</span>{/if}
        </a>
      {/each}
    {/each}
    <div class="bottom">
      <a><Icon name="user" />{ui.user.username}</a>
      <a href="#/dashboard" onclick={(e) => { e.preventDefault(); ui.user.is_admin ? confirmOut.showModal() : logout() }}><Icon name="logout" />Esci</a>
      {#if version}<span class="version muted">sbom_ot {version.current}</span>{/if}
    </div>
  </nav>

  <!-- admin logout asks first; Esc or "Annulla" closes, focus starts on "Annulla" -->
  <dialog bind:this={confirmOut} class="confirm" aria-labelledby="confirm-out-title">
    <form method="dialog">
      <h2 id="confirm-out-title">Uscire dall'amministrazione?</h2>
      <p class="muted">Sei collegato come <b>{ui.user.username}</b>. Per tornare dovrai accedere di nuovo.</p>
      <div class="actions">
        <span class="spacer"></span>
        <!-- svelte-ignore a11y_autofocus: inside a modal dialog autofocus is the recommended way to place initial focus -->
        <button value="cancel" autofocus>Annulla</button>
        <button class="primary" type="button" onclick={() => { confirmOut.close(); logout() }}>Esci</button>
      </div>
    </form>
  </dialog>

  <!-- own password, from the username in the sidebar; closing empties the fields -->
  <dialog bind:this={pwDlg} class="confirm" aria-labelledby="pw-title" onclose={() => pwDlg.querySelector('form')?.reset()}>
    <form onsubmit={changePassword}>
      <h2 id="pw-title">La mia password</h2>
      {#if pwDone}
        <p class="ok">Password cambiata.</p>
        <div class="actions"><span class="spacer"></span><button type="button" class="primary" onclick={() => pwDlg.close()}>Chiudi</button></div>
      {:else}
        <p class="muted">Utente <b>{ui.user.username}</b>.</p>
        {#if ui.error}<p class="error" role="alert">{ui.error}</p>{/if}
        <!-- svelte-ignore a11y_autofocus: inside a modal dialog autofocus is the recommended way to place initial focus -->
        <input name="old" type="password" placeholder="Password attuale" autocomplete="current-password" required autofocus />
        <input name="new" type="password" placeholder="Nuova (min. 8)" autocomplete="new-password" minlength="8" required />
        <input name="again" type="password" placeholder="Ripeti nuova" autocomplete="new-password" required />
        <div class="actions">
          <span class="spacer"></span>
          <button type="button" onclick={() => pwDlg.close()}>Annulla</button>
          <button class="primary">Cambia</button>
        </div>
      {/if}
    </form>
  </dialog>

  <div class="content">
    {#if version?.update_available && ui.user.is_admin}
      <div class="update card row">
        {#if updating}
          <span>Aggiornamento a <b>{version.latest}</b> in corso: {version.updater?.message || 'riavvio'}…</span>
        {:else}
          <span>Disponibile la versione <b>{version.latest}</b> (in uso {version.current}) ·
            <a href={version.url} target="_blank" rel="noopener">note di rilascio</a></span>
          {#if version.updater?.state === 'failed'}<span class="error">{version.updater.message}</span>{/if}
          <span class="spacer"></span>
          {#if version.updater}
            <button class="primary" onclick={() => updateDlg.showModal()}>Aggiorna ora</button>
          {:else}
            <span class="muted">Servizio updater non attivo</span>
          {/if}
        {/if}
      </div>
    {/if}
    <dialog bind:this={updateDlg} class="confirm" aria-labelledby="update-title">
      <form method="dialog">
        <h2 id="update-title">Aggiornare a {version?.latest}?</h2>
        <p class="muted">Prima viene salvato un backup del database in <code>backups/</code>. L'app resta non disponibile per circa un minuto; se la nuova versione non risponde torna quella attuale.</p>
        <div class="actions">
          <span class="spacer"></span>
          <!-- svelte-ignore a11y_autofocus: inside a modal dialog autofocus is the recommended way to place initial focus -->
          <button value="cancel" autofocus>Annulla</button>
          <button class="primary" type="button" onclick={startUpdate}>Aggiorna</button>
        </div>
      </form>
    </dialog>
    {#if ui.error}<p class="error" role="alert">{ui.error}</p>{/if}
    <main>
      {#if !allowed}
        <p class="muted">Non hai l'autorizzazione per questa sezione.</p>
      {:else if route[0] === 'users'}
        <Users />
      {:else if route[0] === 'permissions'}
        <Permissions />
      {:else if route[0] === 'backup'}
        <Backup />
      {:else if route[0] === 'products'}
        <Products />
      {:else if route[0] === 'product'}
        {#key route.join('/')}<Product id={route[1]} rid={route[2] ?? ''} />{/key}
      {:else if route[0] === 'cpe-auto'}
        {#key route[1]}<CpeAuto rid={route[1]} />{/key}
      {:else if route[0] === 'add-component'}
        {#key route[1]}<AddComponent rid={route[1]} />{/key}
      {:else if route[0] === 'component'}
        {#key route[1]}<Component id={route[1]} />{/key}
      {:else if route[0] === 'customers'}
        {#key route[1]}<Customers tab={route[1] ?? ''} />{/key}
      {:else if route[0] === 'customer'}
        {#key route[1]}<Customer id={route[1]} />{/key}
      {:else if route[0] === 'devices'}
        {#key route[1]}<Devices tab={route[1] ?? ''} />{/key}
      {:else if route[0] === 'tools'}
        <Tools />
      {:else if route[0] === 'device'}
        {#key route[1]}<Device id={route[1]} edit={route[2] === 'edit'} />{/key}
      {:else if route[0] === 'advisories'}
        <Advisories />
      {:else if route[0] === 'advisory'}
        {#key route[1]}<Advisory pk={route[1]} from={route[2] ?? ''} />{/key}
      {:else if route[0] === 'sources'}
        <Sources />
      {:else if route[0] === 'source'}
        {#key route[1]}<Source id={route[1]} />{/key}
      {:else if route[0] === 'documents'}
        <Documents />
      {:else if route[0] === 'flow'}
        <Flow section={route[1]} />
      {:else if route[0] === 'glossary'}
        <Glossary />
      {:else}
        <Dashboard />
      {/if}
    </main>
  </div>
</div>
{/if}
