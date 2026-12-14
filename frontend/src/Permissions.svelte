<script>
  // rights matrix: one row per user, one checkbox per permission; each click saves at once
  import { api, json, ui } from './api.svelte.js'

  let users = $state([])
  let perms = $state([])
  const load = async () => { users = await api('/users') }

  async function toggle(u, key, on) {
    const permissions = on ? [...u.permissions, key] : u.permissions.filter((k) => k !== key)
    try {
      await api(`/users/${u.id}`, json('PUT', { permissions }))
      if (u.id === ui.user.id) ui.user = await api('/auth/me')  // own rights: refresh the sidebar
    } finally { await load() }  // a refusal (last admin) puts the checkbox back
  }

  api('/auth/permissions').then((p) => (perms = p))
  load()
</script>

<div class="crumbs">Amministrazione</div>
<h1>Autorizzazioni</h1>
<p class="muted">Tutti gli utenti vedono tutto; le modifiche richiedono l'autorizzazione corrispondente. Un utente senza autorizzazioni è in sola lettura.</p>

<div class="table-wrap">
  <table>
    <thead>
      <tr><th>Utente</th>{#each perms as p}<th title={p.description}>{p.label}</th>{/each}</tr>
    </thead>
    <tbody>
      {#each users as u (u.id)}
        <tr>
          <td>{u.username}</td>
          {#each perms as p}
            <td><input type="checkbox" checked={u.permissions.includes(p.key)} onchange={(e) => toggle(u, p.key, e.target.checked)}
                       aria-label={`${u.username}: ${p.label}`} /></td>
          {/each}
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<h2>Cosa consente ciascuna</h2>
<dl>
  {#each perms as p}<dt>{p.label}</dt><dd class="muted">{p.description}</dd>{/each}
</dl>
