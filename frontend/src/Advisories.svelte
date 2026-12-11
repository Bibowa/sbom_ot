<script>
  import { api, num, ENRICH_TYPES } from './api.svelte.js'
  import { EMPTY, ADVANCED, clone, changed } from './advisories/filters.js'
  import SavedSearches from './advisories/SavedSearches.svelte'
  import SearchBox from './advisories/SearchBox.svelte'
  import Filters from './advisories/Filters.svelte'
  import ActiveFilters from './advisories/ActiveFilters.svelte'
  import AdvisoryTable from './advisories/AdvisoryTable.svelte'
  import Pager from './advisories/Pager.svelte'

  // "Vedi tutti gli advisory" on a source page preselects that source (a group member is not in the select: added)
  const pre = JSON.parse(sessionStorage.advSource ?? 'null')
  delete sessionStorage.advSource
  // the filters survive opening an advisory and coming back (same tab)
  const init = { ...clone(EMPTY), ...JSON.parse(sessionStorage.advFilters ?? '{}'), ...(pre ? { source_id: pre.id } : {}) }
  if (!Array.isArray(init.severity)) init.severity = init.severity ? [init.severity] : []
  let f = $state(init)
  let page = $state(1)
  let data = $state({ total: 0, items: [] })
  let summary = $state({ categories: {}, severities: {} })
  let sources = $state([])
  let more = $state(false)
  let loading = $state(false)
  let searches
  let timer, seq = 0

  let active = $derived(changed(f))
  let advancedOn = $derived(ADVANCED.filter((k) => k in active).length)
  let pages = $derived(Math.max(1, Math.ceil(data.total / f.size)))
  let first = $derived(data.total ? (page - 1) * f.size + 1 : 0)

  async function load() {
    sessionStorage.advFilters = JSON.stringify(f)
    const p = new URLSearchParams({ page, size: f.size, sort: f.sort, dir: f.dir })
    for (const [k, v] of Object.entries(changed(f))) {
      if (['size', 'sort', 'dir'].includes(k)) continue
      p.set(k, Array.isArray(v) ? v.join(',') : v)
    }
    const mine = ++seq
    loading = true
    try {
      const d = await api(`/advisories?${p}`)
      if (mine === seq) data = d  // a slower earlier answer must not overwrite a newer one
    } finally {
      if (mine === seq) loading = false
    }
  }
  const reload = () => { page = 1; load() }
  const later = () => { clearTimeout(timer); timer = setTimeout(reload, 350) }
  function sortBy(k) {
    if (f.sort === k) f.dir = f.dir === 'desc' ? 'asc' : 'desc'
    else { f.sort = k; f.dir = ['id', 'title', 'source'].includes(k) ? 'asc' : 'desc' }
    reload()
  }
  function apply(x) { f = { ...clone(EMPTY), ...clone(x) }; more = advancedOn > 0; reload() }
  function clearOne(k) { f[k] = clone(EMPTY[k]); reload() }

  ;(async () => {
    summary = await api('/advisories/summary')
    sources = (await api('/sources')).filter((s) => !ENRICH_TYPES.includes(s.type))
    if (pre && !sources.some((s) => s.id === pre.id)) sources = [...sources, pre]
    more = advancedOn > 0
    load()
  })()
</script>

<div class="page-head"><h1>Vulnerabilità</h1></div>
<p class="muted">Advisory copiati nel database dalle fonti (pagina Fonti). Totale nel mirror:
  {num(Object.values(summary.categories).reduce((a, b) => a + b, 0))}</p>

<SavedSearches bind:this={searches} onapply={apply} />

<div class="card filters">
  <SearchBox bind:f {sources} {reload} {later} />
  <Filters bind:f bind:more {summary} {advancedOn} {reload} {later} />
</div>

<div class="row">
  <ActiveFilters {f} {active} {sources} onclear={clearOne} onreset={() => apply({})} onsave={() => searches.save(active)} />
  <span class="spacer"></span>
  <span class="muted">{loading ? 'caricamento…' : `${num(first)}–${num(Math.min(page * f.size, data.total))} di ${num(data.total)}`}</span>
  <select bind:value={f.size} onchange={reload} aria-label="Righe per pagina">
    {#each [25, 50, 100, 200] as n}<option value={n}>{n} per pagina</option>{/each}
  </select>
</div>

<AdvisoryTable items={data.items} {loading} sort={f.sort} dir={f.dir} onsort={sortBy} />
<Pager {page} {pages} ongo={(p) => { page = p; load() }} />

<style>
  .filters { padding-bottom: .4rem; }
  .filters :global(.row) { margin: .35rem 0; }
</style>
