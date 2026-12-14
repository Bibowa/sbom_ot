<script>
  // horizontal bars of open vulnerabilities, stacked by severity (most severe first), total as a direct label.
  // rows: [{ key, label, sub?, onclick?, counts: { CRITICAL: n, … } }], already sorted
  import { num } from '../api.svelte.js'
  import { SEV_ORDER, SEV_COLOR, SEV_LABEL } from '../ui/theme.js'
  let { rows, empty = 'Nessuna vulnerabilità aperta.' } = $props()

  const total = (r) => SEV_ORDER.reduce((a, s) => a + (r.counts[s] ?? 0), 0)
  let max = $derived(Math.max(1, ...rows.map(total)))
  let hover = $state(null)
</script>

<div class="card bars" role="list">
  {#each rows as r (r.key)}
    <div class="bar-row" role="listitem" onmouseenter={() => (hover = r.key)} onmouseleave={() => (hover = null)}>
      <div class="label" title={r.label}>
        {#if r.onclick}<button class="link" onclick={r.onclick}>{r.label}</button>{:else}{r.label}{/if}
        {#if r.sub}<span class="muted"> {r.sub}</span>{/if}
      </div>
      <div class="track">
        <div class="fill" style:width={`${(100 * total(r)) / max}%`}>
          {#each SEV_ORDER as s}{#if r.counts[s]}<i style:flex={r.counts[s]} style:background={SEV_COLOR[s]}></i>{/if}{/each}
        </div>
        <span class="tot">{num(total(r))}</span>
      </div>
      {#if hover === r.key}
        <div class="tip">
          <b>{r.label}</b>
          {#each SEV_ORDER as s}{#if r.counts[s]}<div><i class="sw" style:background={SEV_COLOR[s]}></i>{SEV_LABEL[s]} <span>{r.counts[s]}</span></div>{/if}{/each}
        </div>
      {/if}
    </div>
  {:else}
    <p class="muted">{empty}</p>
  {/each}
  {#if rows.length}
    <div class="legend muted">{#each SEV_ORDER as s}<span><i class="sw" style:background={SEV_COLOR[s]}></i>{SEV_LABEL[s]}</span>{/each}</div>
  {/if}
</div>

<style>
  .bars { margin: .5rem 0 1.5rem; }
  .bar-row { position: relative; display: grid; grid-template-columns: minmax(8rem, 40%) 1fr; gap: .6rem; align-items: center; padding: .2rem 0; }
  .label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: .85rem; }
  .track { display: flex; align-items: center; gap: .4rem; }
  .fill { display: flex; gap: 2px; height: 14px; min-width: 4px; }
  .fill i { min-width: 3px; }
  .fill i:last-child { border-radius: 0 4px 4px 0; }
  .tot { font-size: .8rem; font-variant-numeric: tabular-nums; color: var(--muted); }
  .tip { position: absolute; z-index: 2; left: 40%; top: 100%; width: 170px; background: var(--panel); border: 1px solid var(--line);
    border-radius: var(--radius); padding: .4rem .6rem; font-size: .8rem; box-shadow: 0 2px 8px rgba(0, 0, 0, .12); pointer-events: none; }
  .tip div { display: flex; align-items: center; }
  .tip span { margin-left: auto; font-variant-numeric: tabular-nums; }
  .legend { display: flex; gap: .9rem; flex-wrap: wrap; font-size: .8rem; margin-top: .5rem; }
</style>
