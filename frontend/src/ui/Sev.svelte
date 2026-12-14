<script>
  // severity badge: warm filled colour by level (app.css .crit/.high/.med/.low), optional CVSS score.
  // children replace the text, e.g. counters: <Sev severity="HIGH">A 3</Sev>
  import { sevClass } from './theme.js'
  let { severity, cvss = null, title = undefined, children } = $props()
</script>

<span class="badge {sevClass(severity)}" {title}>{#if children}{@render children()}{:else}{severity || 'N.D.'}{cvss != null && cvss !== '' ? ` ${cvss}` : ''}{/if}</span>
