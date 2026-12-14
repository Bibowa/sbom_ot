<script>
  // user list ("users" permission): create, edit name and rights, reset password, delete
  import { api, json, ui, when } from './api.svelte.js'

  let users = $state([])
  let perms = $state([])
  let saved = $state('')
  const load = async () => { users = await api('/users') }
  const label = (k) => perms.find((p) => p.key === k)?.label ?? k

  // one dialog for "Nuovo utente" (editing = {}) and "Modifica" (editing = the user)
  let editDlg = $state(), editing = $state(null)
  function openEdit(u) { ui.error = ''; editing = u; editDlg.showModal() }
  async function save(e) {
    e.preventDefault()
    const f = e.target, u = editing
    const body = { username: f.username.value, permissions: perms.map((p) => p.key).filter((k) => f[k].checked) }
    if (!u.id) await api('/users', json('POST', { ...body, password: f.password.value }))
    else await api(`/users/${u.id}`, json('PUT', body))
    editDlg.close()
    saved = u.id ? `Utente ${body.username} aggiornato.` : `Utente ${body.username} creato.`
    if (u.id === ui.user.id) ui.user = await api('/auth/me')  // own rename or rights: refresh the sidebar
    await load()
  }

  let resetDlg = $state(), resetUser = $state(null)
  function openReset(u) { ui.error = ''; resetUser = u; resetDlg.showModal() }
  async function resetPassword(e) {
    e.preventDefault()
    const f = e.target, u = resetUser
    if (f.password.value !== f.again.value) { ui.error = 'Le due password non coincidono'; return }
    await api(`/users/${u.id}`, json('PUT', { password: f.password.value }))
    resetDlg.close()
    saved = `Password di ${u.username} reimpostata.`
  }
  async function remove(u) {
    if (!confirm(`Eliminare l'utente ${u.username}?`)) return
    await api(`/users/${u.id}`, { method: 'DELETE' })
    await load()
  }

  api('/auth/permissions').then((p) => (perms = p))
  load()
</script>

<div class="crumbs">Amministrazione</div>
<h1>Utenti</h1>
{#if saved}<p class="ok">{saved}</p>{/if}
<p><button class="primary" onclick={() => openEdit({ username: '', permissions: ['portfolio'] })}>Nuovo utente</button></p>

<div class="table-wrap">
  <table>
    <thead><tr><th>Utente</th><th>Autorizzazioni</th><th>Creato</th><th></th></tr></thead>
    <tbody>
      {#each users as u (u.id)}
        <tr>
          <td>{u.username}</td>
          <td>{u.permissions.length ? u.permissions.map(label).join(', ') : 'Sola lettura'}</td>
          <td class="nowrap">{when(u.created_at)}</td>
          <td class="actions">
            <button class="small" onclick={() => openEdit(u)}>Modifica</button>
            <button class="small" onclick={() => openReset(u)}>Reimposta password</button>
            {#if u.id !== ui.user.id}<button class="small danger" onclick={() => remove(u)}>Elimina</button>{/if}
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<!-- forms are recreated per user (key) so fields start from that user -->
<dialog bind:this={editDlg} class="confirm" aria-labelledby="edit-title" onclose={() => (editing = null)}>
  {#key editing}
    {#if editing}
      <form onsubmit={save}>
        <h2 id="edit-title">{editing.id ? 'Modifica utente' : 'Nuovo utente'}</h2>
        {#if ui.error}<p class="error" role="alert">{ui.error}</p>{/if}
        <!-- svelte-ignore a11y_autofocus: inside a modal dialog autofocus is the recommended way to place initial focus -->
        <input name="username" value={editing.username} placeholder="Nome utente" required autofocus />
        {#if !editing.id}<input name="password" type="password" placeholder="Password (min. 8)" autocomplete="new-password" minlength="8" required />{/if}
        <fieldset class="perms">
          <legend>Autorizzazioni (senza nessuna: sola lettura)</legend>
          {#each perms as p}
            <label title={p.description}><input name={p.key} type="checkbox" checked={editing.permissions.includes(p.key)} /> {p.label}</label>
          {/each}
        </fieldset>
        <div class="actions">
          <span class="spacer"></span>
          <button type="button" onclick={() => editDlg.close()}>Annulla</button>
          <button class="primary">{editing.id ? 'Salva' : 'Crea'}</button>
        </div>
      </form>
    {/if}
  {/key}
</dialog>

<dialog bind:this={resetDlg} class="confirm" aria-labelledby="reset-title" onclose={() => (resetUser = null)}>
  {#key resetUser}
    {#if resetUser}
      <form onsubmit={resetPassword}>
        <h2 id="reset-title">Reimposta password</h2>
        <p class="muted">Nuova password per <b>{resetUser.username}</b>.</p>
        {#if ui.error}<p class="error" role="alert">{ui.error}</p>{/if}
        <!-- svelte-ignore a11y_autofocus: inside a modal dialog autofocus is the recommended way to place initial focus -->
        <input name="password" type="password" placeholder="Nuova (min. 8)" autocomplete="new-password" minlength="8" required autofocus />
        <input name="again" type="password" placeholder="Ripeti nuova" autocomplete="new-password" required />
        <div class="actions">
          <span class="spacer"></span>
          <button type="button" onclick={() => resetDlg.close()}>Annulla</button>
          <button class="primary">Reimposta</button>
        </div>
      </form>
    {/if}
  {/key}
</dialog>
