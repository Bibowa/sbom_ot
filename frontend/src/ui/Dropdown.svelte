<script>
  // filter button with a panel below it. Native <details>: the shared name keeps one open at a time;
  // a click outside or Esc closes it. `value`: how many filters are set or what is selected
  let { label, value = '', children } = $props()
  let el = $state(), panel = $state()
  // a panel that would leave the window moves left
  function place() {
    panel.style.translate = ''
    panel.style.translate = `${Math.min(0, document.documentElement.clientWidth - 16 - panel.getBoundingClientRect().right)}px`
  }
  function key(e) {
    if (e.key !== 'Escape' || !el.open) return
    el.open = false
    el.querySelector('summary').focus()
  }
</script>

<svelte:window onclick={(e) => { if (el.open && !el.contains(e.target)) el.open = false }} onkeydown={key} />

<details name="dropdown" class="dd" bind:this={el} ontoggle={() => el.open && place()}>
  <summary class:on={value}>{label}{#if value}<b>{value}</b>{/if}<span class="caret" aria-hidden="true"></span></summary>
  <div class="panel" bind:this={panel}>{@render children()}</div>
</details>

<style>
  .dd { position: relative; }
  summary { list-style: none; display: inline-flex; align-items: center; gap: .45rem; padding: .35rem .75rem; white-space: nowrap; user-select: none;
            border: 1px solid var(--line-2); border-radius: var(--radius); background: var(--panel-2); color: var(--ink-2); font-weight: 500;
            transition: background var(--ease), border-color var(--ease), color var(--ease); }
  summary::-webkit-details-marker { display: none; }
  summary:hover, .dd[open] > summary { background: var(--hover); color: var(--ink); }
  summary.on { background: var(--accent-bg); border-color: var(--accent); color: var(--accent); }
  summary b { font-weight: 650; max-width: 14rem; overflow: hidden; text-overflow: ellipsis; }
  .caret { width: .4rem; height: .4rem; border: solid currentColor; border-width: 0 1.5px 1.5px 0; transform: translateY(-2px) rotate(45deg); opacity: .7; transition: transform var(--ease); }
  .dd[open] .caret { transform: translateY(1px) rotate(225deg); }
  .panel { position: absolute; z-index: 5; top: calc(100% + .35rem); left: 0; min-width: 16rem; width: max-content; max-width: calc(100vw - 2rem); max-height: 26rem; overflow-y: auto; padding: .5rem;
           background: var(--panel); border: 1px solid var(--line-2); border-radius: var(--radius); box-shadow: var(--shadow); }
  /* panel content: option rows and small headings */
  .panel :global(.opt) { display: flex; align-items: center; gap: .8rem; width: 100%; padding: .35rem .5rem; text-align: left; background: none; border-color: transparent; }
  .panel :global(.opt:hover) { background: var(--hover); border-color: transparent; }
  .panel :global(.opt.on) { background: var(--accent-bg); color: var(--accent); }
  .panel :global(.opt-head) { display: block; padding: .4rem .5rem; font-size: .72rem; font-weight: 600; color: var(--muted); }
</style>
