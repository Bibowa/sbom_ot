<script>
  import { api, json, ui } from './api.svelte.js'

  let busy = $state(false)
  async function login(e) {
    e.preventDefault()
    busy = true
    try {
      ui.user = await api('/auth/login', json('POST', { username: e.target.username.value, password: e.target.password.value }))
    } catch { /* message in ui.error */ } finally { busy = false }
  }
</script>

<div class="login">
  <form class="card" onsubmit={login}>
    <h1>sbom_ot</h1>
    {#if ui.error}<p class="err" role="alert">{ui.error}</p>{/if}
    <label>Utente <input name="username" autocomplete="username" required autofocus /></label>
    <label>Password <input name="password" type="password" autocomplete="current-password" required /></label>
    <button class="primary" disabled={busy}>Accedi</button>
  </form>
</div>

<style>
  .login { min-height: 100vh; display: grid; place-items: center; }
  form { width: 20rem; display: grid; gap: .8rem; padding: 1.5rem; }
  label { display: grid; gap: .25rem; font-weight: 600; color: var(--ink-2); }
  h1 { margin: 0 0 .3rem; }
  .err { margin: 0; }
</style>
