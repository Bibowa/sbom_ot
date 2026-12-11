<script>
  let { f = $bindable(), sources, reload, later } = $props()
</script>

<div class="row">
  <input placeholder="Cerca: ID, titolo, prodotto (CVE-2024-…, SSA-…, openssl…). Più parole = tutte" class="wide"
    bind:value={f.q} oninput={later} aria-label="Cerca" />
  <label class="muted"><input type="checkbox" checked={f.scope === 'all'}
    onchange={(e) => { f.scope = e.target.checked ? 'all' : 'id_title'; if (f.q) reload() }} /> anche descrizione e CVE collegate</label>
  <select bind:value={f.source_id} onchange={reload} aria-label="Fonte">
    <option value="">Tutte le fonti</option>
    {#each sources as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
  </select>
</div>
