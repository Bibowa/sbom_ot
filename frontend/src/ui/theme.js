// presentation rules shared by components and charts. Colour grammar (see app.css header):
// warm filled = severity · cool tag = category/type · violet = exploitation · soft pill = status

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', 'N.D.']  // N.D.: the source gives no severity
export const sevClass = (s) => ({ CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low' })[s] ?? ''
// inventory charts and counters: NONE and missing severities fold into N.D.
export const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'N.D.']
export const sevKey = (s) => (SEV_ORDER.includes(s) ? s : 'N.D.')
// warm pastel ordinal ramp on the dark theme (rose > coral > amber > sand), same values as --sev-* in app.css; N.D. neutral gray
export const SEV_COLOR = { CRITICAL: '#ff7b8c', HIGH: '#ff8a6a', MEDIUM: '#f4cd7c', LOW: '#e3d9c2', 'N.D.': '#7d879a' }
export const SEV_LABEL = { CRITICAL: 'Critiche', HIGH: 'Alte', MEDIUM: 'Medie', LOW: 'Basse', 'N.D.': 'N.D.' }

// categories/types: hues away from warm (severity) and violet (exploitation)
const CAT_HUES = [172, 190, 205, 222, 238]
// component types sit side by side in tables: one fixed, well-separated hue each
const TYPE_HUES = { device: 215, firmware: 160, 'operating-system': 95, application: 310, library: 188,
  framework: 245, container: 125, file: 60 }
export const catHue = (s = '') => TYPE_HUES[String(s).toLowerCase()] ?? CAT_HUES[[...String(s).toLowerCase()].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7) % CAT_HUES.length]

// EPSS: probability of exploitation in the next 30 days
export const epssText = (e) => (e == null ? '' : `${(e * 100).toFixed(e < 0.01 ? 2 : 1)}%`)
export const epssClass = (e) => (e == null ? '' : e >= 0.1 ? 'epss-hi' : e >= 0.01 ? 'epss-mid' : '')

// triage status of a finding (backend value -> Italian label, pill class): sand = to do, rose = confirmed, mint = closed, gray = wrong match
export const TRIAGE = {
  in_triage: ['Da valutare', 'queue'],
  affected: ['Vulnerabile', 'err'],
  not_affected: ['Non vulnerabile', 'ok'],
  fixed: ['Risolta', 'ok'],
  false_positive: ['Falso positivo', ''],
}

// status pills
export function sourcePill(s) {
  if (s.running) return ['run', 'in corso']
  return { ok: ['OK', 'OK'], errore: ['err', 'ERRORE'], 'in coda': ['queue', 'IN CORSO'] }[s.status] ?? ['', s.status]
}
export const logPill = (st) => ({ ok: 'ok', errore: 'err', 'in corso': 'run', interrotto: 'queue' })[st] ?? ''
