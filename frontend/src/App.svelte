<script>
  // layout as in Dependency-Track: sections in a left sidebar, administration grouped apart
  import { ui } from './api.svelte.js'
  import Dashboard from './Dashboard.svelte'
  import Products from './Products.svelte'
  import Product from './Product.svelte'
  import Component from './Component.svelte'
  import AddComponent from './AddComponent.svelte'
  import CpeAuto from './CpeAuto.svelte'
  import Advisories from './Advisories.svelte'
  import Advisory from './Advisory.svelte'
  import Sources from './Sources.svelte'
  import Source from './Source.svelte'
  import Glossary from './Glossary.svelte'
  import Documents from './Documents.svelte'
  import Tools from './Tools.svelte'
  import Devices from './Devices.svelte'
  import Device from './Device.svelte'

  // hash routes: #/dashboard  #/products  #/product/<id>[/<release id>]  #/component/<id>  #/add-component/<release id>
  // #/cpe-auto/<release id>  #/devices[/review]  #/device/<id>[/edit]  #/advisories  #/advisory/<pk>  #/sources  #/source/<id>  #/documents  #/tools  #/glossary
  let hash = $state(location.hash)
  window.addEventListener('hashchange', () => { hash = location.hash; ui.error = '' })
  let route = $derived((hash.slice(2) || 'dashboard').split('/'))

  const NAV = [
    { title: '', items: [{ href: 'dashboard', label: 'Dashboard', icon: '▦', routes: ['dashboard'] }] },
    { title: 'Portafoglio', items: [
      { href: 'products', label: 'Oggetti', icon: '▣', routes: ['products', 'product', 'component', 'add-component', 'cpe-auto'] },
      { href: 'devices', label: 'Dispositivi', icon: '▢', routes: ['devices', 'device'] },
      { href: 'advisories', label: 'Vulnerabilità', icon: '⚠', routes: ['advisories', 'advisory'] },
    ] },
    { title: 'Strumenti', items: [{ href: 'tools', label: 'PRONETA → SBOM', icon: '⇄', routes: ['tools'] }] },
    { title: 'Amministrazione', items: [
      { href: 'sources', label: 'Fonti', icon: '⇅', routes: ['sources', 'source'] },
      { href: 'documents', label: 'Documenti', icon: '▤', routes: ['documents'] },
    ] },
    { title: 'Aiuto', items: [{ href: 'glossary', label: 'Glossario', icon: '?', routes: ['glossary'] }] },
  ]
</script>

<div class="shell">
  <nav class="sidebar" aria-label="Sezioni">
    <a class="brand" href="#/dashboard">sbom_ot</a>
    {#each NAV as g}
      {#if g.title}<div class="group">{g.title}</div>{/if}
      {#each g.items as it}
        <a href={`#/${it.href}`} class:active={it.routes.includes(route[0])} aria-current={it.routes.includes(route[0]) ? 'page' : undefined}>
          <span class="icon" aria-hidden="true">{it.icon}</span>{it.label}
        </a>
      {/each}
    {/each}
  </nav>

  <div class="content">
    {#if ui.error}<p class="error" role="alert">{ui.error}</p>{/if}
    <main>
      {#if route[0] === 'products'}
        <Products />
      {:else if route[0] === 'product'}
        {#key route.join('/')}<Product id={route[1]} rid={route[2] ?? ''} />{/key}
      {:else if route[0] === 'cpe-auto'}
        {#key route[1]}<CpeAuto rid={route[1]} />{/key}
      {:else if route[0] === 'add-component'}
        {#key route[1]}<AddComponent rid={route[1]} />{/key}
      {:else if route[0] === 'component'}
        {#key route[1]}<Component id={route[1]} />{/key}
      {:else if route[0] === 'devices'}
        {#key route[1]}<Devices tab={route[1] ?? ''} />{/key}
      {:else if route[0] === 'tools'}
        <Tools />
      {:else if route[0] === 'device'}
        {#key route[1]}<Device id={route[1]} edit={route[2] === 'edit'} />{/key}
      {:else if route[0] === 'advisories'}
        <Advisories />
      {:else if route[0] === 'advisory'}
        {#key route[1]}<Advisory pk={route[1]} />{/key}
      {:else if route[0] === 'sources'}
        <Sources />
      {:else if route[0] === 'source'}
        {#key route[1]}<Source id={route[1]} />{/key}
      {:else if route[0] === 'documents'}
        <Documents />
      {:else if route[0] === 'glossary'}
        <Glossary />
      {:else}
        <Dashboard />
      {/if}
    </main>
  </div>
</div>
