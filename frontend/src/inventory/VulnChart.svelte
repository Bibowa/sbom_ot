<script>
  // Vulnerabilities of an object over time, as on Dependency-Track: open ones stacked by severity, resolved as a line.
  // Rebuilt from finding.created_at / resolved_at (no daily snapshots).
  // ponytail: a reopened finding loses its earlier resolved period; add a snapshot table if that history matters.
  import { OPEN, num } from '../api.svelte.js'
  import { SEV_ORDER, SEV_COLOR as COLOR, SEV_LABEL as LABEL, sevKey } from '../ui/theme.js'

  let { findings } = $props()
  const RESOLVED = "#8fd8a8" // --ok
  const H = 230, PAD = { t: 12, r: 70, b: 26, l: 40 }

  let w = $state(800)
  let hover = $state(null) // index of the hovered day

  const day = (t) => String(t ?? '').slice(0, 10)
  const isoDay = (d) => d.toISOString().slice(0, 10)

  let totals = $derived.by(() => {
    const t = Object.fromEntries(SEV_ORDER.map((s) => [s, 0]))
    let resolved = 0
    for (const f of findings) OPEN.includes(f.status) ? t[sevKey(f.advisory.severity)]++ : resolved++
    return { ...t, resolved }
  })

  // one point per day, from the day before the first finding to today
  // ponytail: O(days × findings), fine for a few thousand findings; switch to per-day deltas beyond that
  let points = $derived.by(() => {
    if (!findings.length) return []
    const first = new Date(findings.map((f) => day(f.created_at)).sort()[0] + 'T00:00:00Z')
    first.setUTCDate(first.getUTCDate() - 1)
    const days = []
    for (const d = first, end = isoDay(new Date()); isoDay(d) <= end; d.setUTCDate(d.getUTCDate() + 1)) days.push(isoDay(d))
    return days.map((d) => {
      const p = { day: d, resolved: 0, ...Object.fromEntries(SEV_ORDER.map((s) => [s, 0])) }
      for (const f of findings) {
        if (day(f.created_at) > d) continue
        if (f.resolved_at && day(f.resolved_at) <= d) p.resolved++
        else if (OPEN.includes(f.status) || f.resolved_at) p[sevKey(f.advisory.severity)]++
        else p.resolved++ // closed before resolved_at existed
      }
      return p
    })
  })

  const openSum = (p) => SEV_ORDER.reduce((a, s) => a + p[s], 0)
  function niceStep(max) {
    const raw = Math.max(1, max) / 4, mag = 10 ** Math.floor(Math.log10(raw))
    return [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw)
  }
  let step = $derived(niceStep(Math.max(0, ...points.map((p) => Math.max(openSum(p), p.resolved)))))
  let ymax = $derived(step * Math.max(1, Math.ceil(Math.max(0, ...points.map((p) => Math.max(openSum(p), p.resolved))) / step)))
  let ticks = $derived(Array.from({ length: Math.round(ymax / step) + 1 }, (_, i) => i * step))
  // step chart: day i spans [x(i), x(i+1)], counts change only at day boundaries
  const x = (i) => PAD.l + (i * (w - PAD.l - PAD.r)) / Math.max(1, points.length)
  const steps = (vals) => vals.flatMap((v, i) => [`${x(i)},${y(v)}`, `${x(i + 1)},${y(v)}`])
  const y = (v) => H - PAD.b - (v * (H - PAD.t - PAD.b)) / ymax

  // stacked bands, CRITICAL anchored on the baseline
  let bands = $derived(SEV_ORDER.map((s, k) => {
    const below = (p) => SEV_ORDER.slice(0, k).reduce((a, q) => a + p[q], 0)
    const top = steps(points.map((p) => below(p) + p[s]))
    const bottom = steps(points.map(below)).reverse()
    return { s, d: `M${top.join('L')}L${bottom.join('L')}Z` }
  }).filter((b) => points.some((p) => p[b.s])))
  let resolvedLine = $derived('M' + steps(points.map((p) => p.resolved)).join('L'))
  let xLabels = $derived(points.length < 2 ? [] : [...new Set([0, Math.floor((points.length - 1) / 2), points.length - 1])])

  function move(e) {
    const r = e.currentTarget.getBoundingClientRect()
    const i = Math.floor(((e.clientX - r.left - PAD.l) / (w - PAD.l - PAD.r)) * points.length)
    hover = Math.min(points.length - 1, Math.max(0, i))
  }
  // only the days where something changed, for the table view
  let changes = $derived(points.filter((p, i) => !i || SEV_ORDER.some((s) => p[s] !== points[i - 1][s]) || p.resolved !== points[i - 1].resolved))
</script>

<div class="tiles">
  {#each SEV_ORDER as s}
    <div class="stat"><b>{num(totals[s])}</b><span><i class="sw" style:background={COLOR[s]}></i>{LABEL[s]} aperte</span></div>
  {/each}
  <div class="stat"><b>{num(totals.resolved)}</b><span><i class="sw line" style:background={RESOLVED}></i>Risolte</span></div>
</div>

{#if points.length > 1}
  <div class="chart" bind:clientWidth={w}>
    <svg width={w} height={H} role="img" aria-label="Vulnerabilità aperte per severità e risolte nel tempo">
      {#each ticks as t}
        <line x1={PAD.l} x2={w - PAD.r} y1={y(t)} y2={y(t)} class="grid" />
        <text x={PAD.l - 6} y={y(t) + 4} text-anchor="end" class="axis">{t}</text>
      {/each}
      {#each xLabels as i}
        <text x={x(i + 0.5)} y={H - 8} text-anchor="middle" class="axis">{points[i].day}</text>
      {/each}
      {#each bands as b (b.s)}<path d={b.d} fill={COLOR[b.s]} style:stroke="var(--panel)" stroke-width="1.5" stroke-linejoin="round" />{/each}
      <path d={resolvedLine} fill="none" stroke={RESOLVED} stroke-width="2" stroke-dasharray="5 3" />
      <text x={w - PAD.r + 6} y={y(points.at(-1).resolved) + 4} class="axis">risolte</text>
      {#if openSum(points.at(-1))}<text x={w - PAD.r + 6} y={y(openSum(points.at(-1))) + 4} class="axis">aperte</text>{/if}
      {#if hover != null}<line x1={x(hover + 0.5)} x2={x(hover + 0.5)} y1={PAD.t} y2={H - PAD.b} class="cross" />{/if}
      <rect x={PAD.l} y={PAD.t} width={Math.max(0, w - PAD.l - PAD.r)} height={H - PAD.t - PAD.b} fill="transparent"
        role="presentation" onmousemove={move} onmouseleave={() => (hover = null)} />
    </svg>
    {#if hover != null}
      {@const p = points[hover]}
      <div class="tip" style:left={`${Math.min(x(hover + 0.5) + 12, w - 190)}px`}>
        <b>{p.day}</b>
        {#each SEV_ORDER as s}<div><i class="sw" style:background={COLOR[s]}></i>{LABEL[s]} <span>{p[s]}</span></div>{/each}
        <div><i class="sw line" style:background={RESOLVED}></i>Risolte <span>{p.resolved}</span></div>
      </div>
    {/if}
  </div>
  <details>
    <summary class="muted">Dati del grafico</summary>
    <table>
      <thead><tr><th>Giorno</th>{#each SEV_ORDER as s}<th class="num">{LABEL[s]}</th>{/each}<th class="num">Risolte</th></tr></thead>
      <tbody>{#each changes as p (p.day)}<tr><td>{p.day}</td>{#each SEV_ORDER as s}<td class="num">{p[s]}</td>{/each}<td class="num">{p.resolved}</td></tr>{/each}</tbody>
    </table>
  </details>
{:else}
  <p class="muted">Nessuna vulnerabilità rilevata: importa una SBOM e lancia la scansione.</p>
{/if}

<style>
  .tiles { display: flex; gap: .6rem; flex-wrap: wrap; margin: .6rem 0; }
  .tiles .stat { min-width: 7.5rem; }
  .chart { position: relative; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: .4rem 0; }
  svg { display: block; }
  .grid { stroke: var(--line); stroke-width: 1; }
  .cross { stroke: var(--muted); stroke-width: 1; }
  .axis { font-size: 11px; fill: var(--muted); }
  .tip { position: absolute; top: .5rem; width: 170px; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius);
    padding: .4rem .6rem; font-size: .8rem; box-shadow: 0 2px 8px rgba(0, 0, 0, .12); pointer-events: none; }
  .tip div { display: flex; align-items: center; }
  .tip span { margin-left: auto; font-variant-numeric: tabular-nums; }
  details { margin: .3rem 0 1rem; }
</style>
