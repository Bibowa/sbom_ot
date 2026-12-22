<script>
  import Icon from '../Icon.svelte'
  let { f = $bindable(), reload, later } = $props()
</script>

<div class="search">
  <Icon name="search" />
  <input type="search" placeholder="Cerca ID, titolo o prodotto: CVE-2024-…, SSA-…, openssl…" title="Più parole: devono esserci tutte"
    bind:value={f.q} oninput={later} aria-label="Cerca" />
  <label title="Cerca anche nella descrizione e nelle CVE collegate"><input type="checkbox" checked={f.scope === 'all'}
    onchange={(e) => { f.scope = e.target.checked ? 'all' : 'id_title'; if (f.q) reload() }} /> anche nel testo</label>
</div>

<style>
  .search { display: flex; align-items: center; gap: .6rem; padding: 0 .9rem; background: var(--panel-2); color: var(--muted);
            border: 1px solid var(--line-2); border-radius: var(--radius); transition: border-color var(--ease); }
  .search:focus-within { border-color: var(--accent); outline: 2px solid rgb(245 163 92 / .35); }
  input[type="search"] { flex: 1; min-width: 0; border: 0; outline: 0; background: none; padding: .65rem 0; font-size: 1.05rem; }
  label { display: inline-flex; align-items: center; gap: .4rem; font-size: .85rem; white-space: nowrap; cursor: pointer; }
</style>
