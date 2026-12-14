<script>
  // status pill: either a source ({running, status}) or a sync-log status string
  import { sourcePill, logPill } from './theme.js'
  let { source = null, status = '' } = $props()
  let [cls, label] = $derived(source ? sourcePill(source) : [logPill(status), status])
</script>

<span class="pill {cls}">{label}</span>
