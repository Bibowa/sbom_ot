<script>
  import { ui } from './api.svelte.js'
  import Products from './Products.svelte'
  import Release from './Release.svelte'
  import Advisories from './Advisories.svelte'
  import Advisory from './Advisory.svelte'
  import Sources from './Sources.svelte'
  import Source from './Source.svelte'
  import Glossary from './Glossary.svelte'

  // hash routes: #/products  #/release/<id>  #/advisories  #/advisory/<pk>  #/sources  #/source/<id>  #/glossary
  let hash = $state(location.hash)
  window.addEventListener('hashchange', () => { hash = location.hash; ui.error = '' })
  let route = $derived((hash.slice(2) || 'products').split('/'))
</script>

<header>
  <strong>sbom_ot</strong>
  <a href="#/products" class:active={['products', 'release'].includes(route[0])}>Prodotti</a>
  <a href="#/advisories" class:active={['advisories', 'advisory'].includes(route[0])}>Vulnerabilità</a>
  <a href="#/sources" class:active={['sources', 'source'].includes(route[0])}>Fonti</a>
  <a href="#/glossary" class:active={route[0] === 'glossary'}>Glossario</a>
</header>

{#if ui.error}<p class="error" role="alert">{ui.error}</p>{/if}

<main>
  {#if route[0] === 'release'}
    {#key route[1]}<Release id={route[1]} />{/key}
  {:else if route[0] === 'advisories'}
    <Advisories />
  {:else if route[0] === 'advisory'}
    {#key route[1]}<Advisory pk={route[1]} />{/key}
  {:else if route[0] === 'sources'}
    <Sources />
  {:else if route[0] === 'source'}
    {#key route[1]}<Source id={route[1]} />{/key}
  {:else if route[0] === 'glossary'}
    <Glossary />
  {:else}
    <Products />
  {/if}
</main>
