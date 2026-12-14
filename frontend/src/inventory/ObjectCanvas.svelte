<script>
  // canvas of an object's components: named segments (rectangles) to group them as one thinks of the machine
  // (cabinets, cells, network zones…) and connections between components (cables, buses). Components come from the
  // tray on the left; drag one back there to remove it. Zoom: buttons or Ctrl + wheel.
  // Layout saved on the object, keyed by vendor|name|tag so it carries over to the next SBOM revision.
  import { tick } from 'svelte'
  import { api, json, ui } from '../api.svelte.js'
  import { SEV_ORDER, SEV_COLOR, sevKey } from '../ui/theme.js'

  let { pid, canvas = {}, components = [], onsaved } = $props()

  const W = 180, H = 48, GRID = 10
  const COLORS = ['#5b8def', '#3fb8af', '#4fa3d1', '#6cc070', '#9aa5b8']  // cool hues: warm means severity
  const snap = (v) => Math.round(v / GRID) * GRID
  const editable = ui.user.permissions.includes('portfolio')

  // own working copy of the saved layout (the tab is recreated per revision)
  // svelte-ignore state_referenced_locally
  let segs = $state(structuredClone(canvas.segments ?? []))
  // svelte-ignore state_referenced_locally
  let pos = $state(structuredClone(canvas.items ?? {}))  // also keeps positions of components of other revisions
  // svelte-ignore state_referenced_locally
  let links = $state(structuredClone(canvas.links ?? []))
  const newId = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 6)

  // stable key; components sharing vendor|name|tag in one revision get #2, #3…
  let keyed = $derived.by(() => {
    const seen = {}
    return components.toSorted((a, b) => a.id - b.id).map((c) => {
      const base = `${c.vendor}|${c.name}|${c.tag}`
      seen[base] = (seen[base] ?? 0) + 1
      return { c, k: seen[base] > 1 ? `${base}#${seen[base]}` : base }
    })
  })
  const worst = (c) => SEV_ORDER.find((s) => Object.entries(c.open).some(([k, n]) => n && sevKey(k) === s))
  const openCount = (c) => Object.values(c.open).reduce((a, n) => a + n, 0)
  let placed = $derived(keyed.filter((x) => pos[x.k]))
  let search = $state('')
  let tray = $derived(keyed.filter((x) => !pos[x.k])
    .filter((x) => `${x.c.vendor} ${x.c.name} ${x.c.version} ${x.c.tag}`.toLowerCase().includes(search.toLowerCase()))
    .toSorted((a, b) => SEV_ORDER.indexOf(worst(a.c) ?? 'x') - SEV_ORDER.indexOf(worst(b.c) ?? 'x') || a.c.name.localeCompare(b.c.name)))

  // segment contents: components whose centre is inside it
  const inside = (s, p) => p.x + W / 2 >= s.x && p.x + W / 2 <= s.x + s.w && p.y + H / 2 >= s.y && p.y + H / 2 <= s.y + s.h
  const members = (s) => placed.filter((x) => inside(s, pos[x.k]))

  let board = $state(), scroller = $state()
  let size = $derived({
    w: Math.max(1600, ...segs.map((s) => s.x + s.w + 300), ...placed.map((x) => pos[x.k].x + W + 300)),
    h: Math.max(900, ...segs.map((s) => s.y + s.h + 300), ...placed.map((x) => pos[x.k].y + H + 300)),
  })

  // ---- saving: shortly after the last change
  let status = $state('')
  let timer
  function save() {
    clearTimeout(timer)
    status = 'Salvataggio…'
    timer = setTimeout(async () => {
      const saved = await api(`/products/${pid}/canvas`, json('PUT', { segments: segs, items: pos, links }))
      status = 'Salvato'
      onsaved?.(saved)
    }, 400)
  }

  // ---- segments
  function addSegment() {
    const n = segs.length
    segs.push({ id: newId(), name: `Segmento ${n + 1}`, w: 400, h: 260, color: COLORS[n % COLORS.length],
                x: snap(scroller.scrollLeft / z + 40 + (n % 4) * 20), y: snap(scroller.scrollTop / z + 40 + (n % 4) * 20) })
    save()
  }
  function removeSegment(s) {
    segs.splice(segs.indexOf(s), 1)  // its components stay where they are
    save()
  }
  const nextColor = (s) => { s.color = COLORS[(COLORS.indexOf(s.color) + 1) % COLORS.length]; save() }
  let renaming = $state(null)

  // everything not placed yet, in rows below what is on the canvas
  function placeAll() {
    const top = snap(Math.max(0, ...segs.map((s) => s.y + s.h), ...placed.map((x) => pos[x.k].y + H)) + 40)
    tray.forEach((x, i) => (pos[x.k] = { x: 20 + (i % 6) * (W + 20), y: top + Math.floor(i / 6) * (H + 20) }))
    save()
  }

  // ---- zoom: the board is scaled, a sizer gives the scroller the scaled size; the point under the pointer stays put
  const ZMIN = 0.25, ZMAX = 2
  let z = $state(1)
  async function setZoom(nz, e) {
    nz = Math.min(ZMAX, Math.max(ZMIN, Math.round(nz * 100) / 100))
    const r = scroller.getBoundingClientRect()
    const mx = e ? e.clientX - r.left : r.width / 2, my = e ? e.clientY - r.top : r.height / 2
    const bx = (scroller.scrollLeft + mx) / z, by = (scroller.scrollTop + my) / z
    z = nz
    await tick()
    scroller.scrollLeft = bx * z - mx
    scroller.scrollTop = by * z - my
  }
  // everything on the canvas in view
  async function fit() {
    const xs = [...segs.flatMap((s) => [s.x, s.x + s.w]), ...placed.flatMap((x) => [pos[x.k].x, pos[x.k].x + W])]
    const ys = [...segs.flatMap((s) => [s.y, s.y + s.h]), ...placed.flatMap((x) => [pos[x.k].y, pos[x.k].y + H])]
    if (!xs.length) return setZoom(1)
    const [x0, x1, y0, y1] = [Math.min(...xs) - 20, Math.max(...xs) + 20, Math.min(...ys) - 20, Math.max(...ys) + 20]
    z = Math.min(ZMAX, Math.max(ZMIN, Math.floor(Math.min(scroller.clientWidth / (x1 - x0), scroller.clientHeight / (y1 - y0)) * 100) / 100))
    await tick()
    scroller.scrollLeft = x0 * z
    scroller.scrollTop = y0 * z
  }
  $effect(() => {  // not passive: Ctrl + wheel must not zoom the whole page
    const wheel = (e) => { if (e.ctrlKey) { e.preventDefault(); setZoom(z * (e.deltaY < 0 ? 1.1 : 1 / 1.1), e) } }
    scroller.addEventListener('wheel', wheel, { passive: false })
    return () => scroller.removeEventListener('wheel', wheel)
  })

  // ---- connections: in "Collega" mode click a component, then another; click a line to label or delete it
  let connecting = $state(false), from = $state(null), selected = $state(null)
  let current = $derived(new Set(keyed.map((x) => x.k)))
  let shownLinks = $derived(links.filter((l) => pos[l.a] && pos[l.b] && current.has(l.a) && current.has(l.b)))
  const mid = (k) => ({ x: pos[k].x + W / 2, y: pos[k].y + H / 2 })
  function connect(x) {
    if (!from) { from = x.k; return }
    if (from !== x.k && !links.some((l) => (l.a === from && l.b === x.k) || (l.a === x.k && l.b === from))) {
      links.push({ id: newId(), a: from, b: x.k, label: '' })
      save()
    }
    from = null
  }
  function removeLink(l) {
    links.splice(links.indexOf(l), 1)
    selected = null
    save()
  }
  let sel = $derived(links.find((l) => l.id === selected && shownLinks.includes(l)))
  function key(e) {
    if (e.target.closest('input')) return
    if (e.key === 'Escape') { from = null; selected = null; connecting = false }
    if (sel && editable && (e.key === 'Delete' || e.key === 'Backspace')) removeLink(sel)
  }

  // ---- dragging (pointer events, one gesture at a time); a press without movement opens the component
  let drag = $state(null)
  function at(e) {
    const r = board.getBoundingClientRect()
    return { x: (e.clientX - r.left) / z, y: (e.clientY - r.top) / z }
  }
  function start(e, d) {
    if (e.button !== 0) return
    e.preventDefault()  // no text selection; moves and release are followed on the window (a tray chip leaves the tray)
    drag = { ...d, sx: e.clientX, sy: e.clientY, moved: false }
  }
  function startItem(e, x) {
    if (!editable) return
    if (connecting) { e.preventDefault(); if (pos[x.k]) connect(x); return }
    const p = at(e), cur = pos[x.k]
    start(e, { kind: 'item', x, ox: cur ? p.x - cur.x : W / 2, oy: cur ? p.y - cur.y : H / 2 })
  }
  function startSeg(e, s) {
    if (!editable || e.target.closest('button, input')) return
    const p = at(e)
    // the segment carries its components along
    start(e, { kind: 'seg', s, ox: p.x - s.x, oy: p.y - s.y, from: { x: s.x, y: s.y },
               carried: members(s).map((x) => ({ k: x.k, x: pos[x.k].x, y: pos[x.k].y })) })
  }
  const startResize = (e, s) => { if (editable) { e.stopPropagation(); start(e, { kind: 'resize', s }) } }

  function move(e) {
    if (!drag) return
    if (!drag.moved && Math.abs(e.clientX - drag.sx) + Math.abs(e.clientY - drag.sy) < 5) return
    drag.moved = true
    const p = at(e)
    if (drag.kind === 'item') {
      pos[drag.x.k] = { x: Math.max(0, p.x - drag.ox), y: Math.max(0, p.y - drag.oy) }
    } else if (drag.kind === 'seg') {
      const s = drag.s
      s.x = Math.max(0, p.x - drag.ox)
      s.y = Math.max(0, p.y - drag.oy)
      for (const m of drag.carried) pos[m.k] = { x: Math.max(0, m.x + s.x - drag.from.x), y: Math.max(0, m.y + s.y - drag.from.y) }
    } else {
      drag.s.w = Math.max(200, p.x - drag.s.x)
      drag.s.h = Math.max(120, p.y - drag.s.y)
    }
  }
  function end(e) {
    const d = drag
    drag = null
    if (!d) return
    if (!d.moved) {
      if (d.kind === 'item' && pos[d.x.k]) location.hash = `#/component/${d.x.c.id}`
      return
    }
    if (d.kind === 'item') {
      if (at(e).x < 0) delete pos[d.x.k]  // dropped on the tray: off the canvas
      else pos[d.x.k] = { x: snap(pos[d.x.k].x), y: snap(pos[d.x.k].y) }
    } else {
      for (const k of ['x', 'y', 'w', 'h']) d.s[k] = snap(d.s[k])
      if (d.kind === 'seg') for (const m of d.carried) pos[m.k] = { x: snap(pos[m.k].x), y: snap(pos[m.k].y) }
    }
    save()
  }
  const open = (x) => (location.hash = `#/component/${x.c.id}`)
</script>

<svelte:window onpointermove={move} onpointerup={end} onpointercancel={() => (drag = null)} onkeydown={key} />

<div class="row">
  {#if editable}
    <button class="small primary" onclick={addSegment}>+ Segmento</button>
    <button class="small" class:on={connecting} aria-pressed={connecting} onclick={() => { connecting = !connecting; from = null }}>
      {connecting ? 'Fine collegamenti' : 'Collega'}</button>
    {#if tray.length && !search}<button class="small" onclick={placeAll}>Disponi i {tray.length} da posizionare</button>{/if}
    <span class="muted">{connecting ? (from ? 'Ora clicca il secondo componente (Esc annulla).' : 'Clicca il primo componente da collegare.')
      : 'Trascina i componenti dalla colonna a sinistra; riportali lì per toglierli. Doppio clic sul nome di un segmento per rinominarlo.'}</span>
  {:else}<span class="muted">Sola lettura.</span>{/if}
  <span class="spacer"></span><span class="muted">{status}</span>
  <span class="zoom">
    <button class="small" onclick={() => setZoom(z / 1.25)} disabled={z <= ZMIN} aria-label="Riduci">−</button>
    <button class="small" onclick={() => setZoom(1)} title="Zoom al 100%">{Math.round(z * 100)}%</button>
    <button class="small" onclick={() => setZoom(z * 1.25)} disabled={z >= ZMAX} aria-label="Ingrandisci">+</button>
    <button class="small" onclick={fit} title="Mostra tutto il canvas">Adatta</button>
  </span>
</div>

<div class="canvas-wrap">
  <aside class="tray" aria-label="Componenti da posizionare">
    <input type="search" placeholder="Cerca…" bind:value={search} aria-label="Cerca componente da posizionare" />
    <div class="muted small">{tray.length} da posizionare</div>
    {#each tray as x (x.k)}
      <div class="chip" style:--sev={SEV_COLOR[worst(x.c)] ?? 'var(--line-2)'} title={`${x.c.vendor} ${x.c.name} ${x.c.version}`}
           role="button" tabindex="0" onpointerdown={(e) => startItem(e, x)}
           onkeydown={(e) => e.key === 'Enter' && open(x)}>
        <b>{x.c.name}</b><span class="muted">{[x.c.version, x.c.tag].filter(Boolean).join(' · ')}</span>
        {#if openCount(x.c)}<span class="n">{openCount(x.c)}</span>{/if}
      </div>
    {:else}<p class="muted small">Tutti i componenti sono sul canvas.</p>{/each}
  </aside>

  <div class="scroller" bind:this={scroller}>
   <div style:width="{size.w * z}px" style:height="{size.h * z}px">
    <!-- svelte-ignore a11y_no_static_element_interactions: a click on the empty canvas only clears the selection -->
    <div class="board" class:connecting bind:this={board} style:width="{size.w}px" style:height="{size.h}px" style:transform="scale({z})"
         onpointerdown={(e) => { if (e.target === board || e.target.tagName === 'svg') { selected = null; from = null } }}>
      {#each segs as s (s.id)}
        {@const m = members(s)}
        <section class="seg" style:left="{s.x}px" style:top="{s.y}px" style:width="{s.w}px" style:height="{s.h}px" style:--c={s.color}>
          <!-- svelte-ignore a11y_no_static_element_interactions: drag handle; name, colour and delete are reachable as controls -->
          <header onpointerdown={(e) => startSeg(e, s)} class:grab={editable}>
            {#if editable}<button class="dot" title="Cambia colore" aria-label="Cambia colore" onclick={() => nextColor(s)}></button>{/if}
            {#if renaming === s.id}
              <!-- svelte-ignore a11y_autofocus: the field appears on request, focus belongs there -->
              <input bind:value={s.name} autofocus onblur={() => { renaming = null; save() }}
                     onkeydown={(e) => e.key === 'Enter' && e.currentTarget.blur()} aria-label="Nome del segmento" />
            {:else}
              <span class="name" role="heading" aria-level="3" ondblclick={() => editable && (renaming = s.id)}>{s.name || 'Senza nome'}</span>
            {/if}
            <span class="muted small">{m.length} comp.{#if m.some((x) => openCount(x.c))} · {m.reduce((a, x) => a + openCount(x.c), 0)} vuln. aperte{/if}</span>
            <span class="spacer"></span>
            {#if editable}<button class="x" title="Elimina segmento (i componenti restano)" aria-label="Elimina segmento" onclick={() => removeSegment(s)}>×</button>{/if}
          </header>
          {#if editable}<div class="resize" role="presentation" onpointerdown={(e) => startResize(e, s)}></div>{/if}
        </section>
      {/each}

      <svg class="links" width={size.w} height={size.h} aria-hidden="true">
        {#each shownLinks as l (l.id)}
          {@const a = mid(l.a)}
          {@const b = mid(l.b)}
          <g class:sel={selected === l.id}>
            <line class="hit" x1={a.x} y1={a.y} x2={b.x} y2={b.y} onpointerdown={(e) => { e.stopPropagation(); selected = l.id }} />
            <line class="ln" x1={a.x} y1={a.y} x2={b.x} y2={b.y} />
            {#if l.label}<text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 7} text-anchor="middle">{l.label}</text>{/if}
          </g>
        {/each}
      </svg>
      {#if sel}
        {@const a = mid(sel.a)}
        {@const b = mid(sel.b)}
        <div class="link-edit" style:left="{(a.x + b.x) / 2}px" style:top="{(a.y + b.y) / 2 + 6}px">
          {#if editable}
            <input bind:value={sel.label} oninput={save} placeholder="Etichetta (es. PROFINET)" aria-label="Etichetta del collegamento" />
            <button class="small danger" onclick={() => removeLink(sel)}>Elimina</button>
          {:else}<span class="muted">{sel.label || 'Collegamento'}</span>{/if}
        </div>
      {/if}

      {#each placed as x (x.k)}
        <div class="chip on-board" class:dragging={drag?.x?.k === x.k} class:from={from === x.k} style:left="{pos[x.k].x}px" style:top="{pos[x.k].y}px"
             style:--sev={SEV_COLOR[worst(x.c)] ?? 'var(--line-2)'} title={`${x.c.vendor} ${x.c.name} ${x.c.version}`}
             role="button" tabindex="0" onpointerdown={(e) => startItem(e, x)}
             onclick={() => !editable && open(x)} onkeydown={(e) => e.key === 'Enter' && open(x)}>
          <b>{x.c.name}</b><span class="muted">{[x.c.version, x.c.tag].filter(Boolean).join(' · ')}</span>
          {#if openCount(x.c)}<span class="n">{openCount(x.c)}</span>{/if}
        </div>
      {/each}
    </div>
   </div>
  </div>
</div>

<style>
  .canvas-wrap { display: grid; grid-template-columns: 15rem 1fr; gap: .75rem; height: max(26rem, calc(100vh - 17rem)); }
  .tray { overflow-y: auto; display: flex; flex-direction: column; gap: .4rem; padding-right: .25rem; }
  .tray input { width: 100%; box-sizing: border-box; }
  .small { font-size: .8rem; }
  .scroller { overflow: auto; border: 1px solid var(--line); border-radius: var(--radius); background: var(--bg); }
  .board { position: relative; touch-action: none; user-select: none;
           background-image: radial-gradient(var(--line) 1px, transparent 1px); background-size: 20px 20px; }

  .seg { position: absolute; border: 1px solid var(--c); border-radius: var(--radius);
         background: color-mix(in srgb, var(--c) 9%, transparent); }
  .seg header { display: flex; align-items: center; gap: .4rem; padding: .3rem .5rem;
                background: color-mix(in srgb, var(--c) 22%, transparent); border-radius: var(--radius) var(--radius) 0 0; }
  .seg header.grab { cursor: grab; }
  .seg .name { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .seg header input { flex: 1; min-width: 0; padding: .1rem .3rem; }
  .dot { all: unset; cursor: pointer; width: .8rem; height: .8rem; border-radius: 50%; background: var(--c); flex: none; }
  .x { all: unset; cursor: pointer; padding: 0 .3rem; color: var(--muted); }
  .x:hover { color: var(--ink); }
  .resize { position: absolute; right: 0; bottom: 0; width: 14px; height: 14px; cursor: nwse-resize;
            background: linear-gradient(135deg, transparent 50%, var(--c) 50%); border-radius: 0 0 var(--radius) 0; }

  .chip { position: relative; display: flex; flex-direction: column; justify-content: center; box-sizing: border-box;
          width: 180px; height: 48px; padding: .2rem .5rem .2rem .7rem; flex: none; cursor: grab; touch-action: none;
          background: var(--panel-2); border: 1px solid var(--line-2); border-left: 4px solid var(--sev); border-radius: var(--radius-sm); }
  .chip b, .chip span { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-size: .85rem; }
  .chip .muted { font-size: .75rem; }
  .chip .n { position: absolute; top: -.45rem; right: -.45rem; min-width: 1.1rem; padding: 0 .25rem; border-radius: .6rem;
             background: var(--sev); color: #1b1f27; font-size: .7rem; font-weight: 700; text-align: center; }
  .chip.on-board { position: absolute; z-index: 1; }
  .board { transform-origin: 0 0; }
  .board.connecting .chip { cursor: crosshair; }
  .chip.from { outline: 2px solid var(--accent); outline-offset: 2px; }
  .links { position: absolute; inset: 0; pointer-events: none; overflow: visible; }
  .links .hit { stroke: transparent; stroke-width: 12; pointer-events: stroke; cursor: pointer; }
  .links .ln { stroke: var(--ink-2); stroke-width: 2; }
  .links .sel .ln { stroke: var(--accent); stroke-width: 3; }
  .links text { fill: var(--ink); font-size: 12px; paint-order: stroke; stroke: var(--bg); stroke-width: 4px; }
  .link-edit { position: absolute; z-index: 3; transform: translateX(-50%); display: flex; gap: .3rem; padding: .3rem;
               background: var(--panel); border: 1px solid var(--line-2); border-radius: var(--radius-sm); }
  .link-edit input { width: 12rem; }
  .zoom { display: inline-flex; gap: .2rem; }
  button.on { background: var(--accent-bg); border-color: var(--accent); color: var(--accent); }
  .chip.dragging { z-index: 2; cursor: grabbing; box-shadow: 0 6px 18px rgb(0 0 0 / .4); }
</style>
