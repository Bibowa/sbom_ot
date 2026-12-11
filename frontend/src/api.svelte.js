export const ui = $state({ error: '' })

export async function api(path, opts = {}) {
  ui.error = ''
  const r = await fetch('/api' + path, opts)
  const body = r.headers.get('content-type')?.includes('json') ? await r.json() : null
  if (!r.ok) {
    ui.error = typeof body?.detail === 'string' ? body.detail : r.statusText
    throw new Error(ui.error)
  }
  return body
}

export const json = (method, data) => ({ method, headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) })

export const when = (d) => (d ? String(d).replace('T', ' ').slice(0, 16) : '—')

// "3 min fa", "tra 2 h": backend datetimes are naive UTC
export function ago(d) {
  if (!d) return '—'
  const s = Math.round((Date.now() - new Date(String(d).replace(' ', 'T') + (/[Z+]/.test(String(d).slice(10)) ? '' : 'Z'))) / 1000)
  const a = Math.abs(s)
  const t = a < 60 ? `${a} s` : a < 3600 ? `${Math.round(a / 60)} min` : a < 86400 ? `${Math.round(a / 3600)} h` : `${Math.round(a / 86400)} g`
  return s >= 0 ? `${t} fa` : `tra ${t}`
}

export const dur = (sec) => (sec == null ? '' : sec < 60 ? `${sec} s` : sec < 3600 ? `${Math.floor(sec / 60)} min ${sec % 60} s` : `${Math.floor(sec / 3600)} h ${Math.round((sec % 3600) / 60)} min`)

export const num = (n) => (n == null ? '' : Number(n).toLocaleString('it-IT'))

// EPSS: probability of exploitation in the next 30 days
export const epssText = (e) => (e == null ? '' : `${(e * 100).toFixed(e < 0.01 ? 2 : 1)}%`)
export const epssClass = (e) => (e == null ? '' : e >= 0.1 ? 'epss-hi' : e >= 0.01 ? 'epss-mid' : '')

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE', 'N.D.']  // N.D.: the source gives no severity
export const sevClass = (s) => ({ CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low' })[s] ?? ''
// inventory charts and counters: NONE and missing severities fold into N.D.
export const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'N.D.']
export const sevKey = (s) => (SEV_ORDER.includes(s) ? s : 'N.D.')
export const OPEN = ['in_triage', 'affected']
// one-hue ordinal ramp (darkest = most severe), validated with the dataviz palette script; N.D. neutral gray
export const SEV_COLOR = { CRITICAL: '#5c0a16', HIGH: '#9b1c28', MEDIUM: '#d4453f', LOW: '#ec8a80', 'N.D.': '#a3a9b4' }
export const SEV_LABEL = { CRITICAL: 'Critiche', HIGH: 'Alte', MEDIUM: 'Medie', LOW: 'Basse', 'N.D.': 'N.D.' }
// inherited risk score as in Dependency-Track: critical 10, high 5, medium 3, low 1, unassigned 5
const WEIGHT = { CRITICAL: 10, HIGH: 5, MEDIUM: 3, LOW: 1, 'N.D.': 5 }
export const riskScore = (open = {}) => Object.entries(open).reduce((a, [s, n]) => a + WEIGHT[sevKey(s)] * n, 0)

// sources
export const SOURCE_TYPES = {
  nvd: 'NVD · database nazionale USA (API 2.0)',
  csaf: 'CSAF · advisory del produttore',
  osv: 'OSV · ecosistema open source',
  kev: 'CISA KEV · vulnerabilità sfruttate attivamente',
  euvd_kev: 'ENISA EUVD KEV · vulnerabilità sfruttate (CISA KEV + EU KEV)',
  epss: 'FIRST EPSS · probabilità di sfruttamento',
  hms: 'HMS · advisory PDF del produttore (Anybus, Ewon, Ixxat, Intesis…)',
  csaf_agg: 'Gruppo CSAF · produttori di un aggregatore',
  osv_group: 'Gruppo OSV · ecosistemi open source',
}
export const COUNT_LABEL = { kev: 'CVE in KEV', euvd_kev: 'CVE nel dump ENISA', epss: 'CVE con punteggio' }
export const ENRICH_TYPES = ['kev', 'euvd_kev', 'epss'] // these enrich CVEs, they produce no advisories
export const euvdUrl = (id) => `https://euvd.enisa.europa.eu/vulnerability/${encodeURIComponent(id)}`
export const isActive = (s) => s.running || s.status === 'in coda'
export function sourcePill(s) {
  if (s.running) return ['run', 'in corso']
  return { ok: ['ok', 'ok'], errore: ['err', 'errore'], 'in coda': ['queue', 'in coda'] }[s.status] ?? ['', s.status]
}
export const logPill = (st) => ({ ok: 'ok', errore: 'err', 'in corso': 'run', interrotto: 'queue' })[st] ?? ''

// advisory links come from external feeds: never render javascript:/data: hrefs
export const safeUrl = (u) => (/^https?:\/\//i.test(u ?? '') ? u : undefined)

// device image search: words of the CPE (vendor, product, version), else vendor + name + order number
export function imageWords(d) {
  const p = (d.cpe ?? '').split(':')
  const words = p.length >= 5 ? [p[3], p[4], p[5]] : [d.vendor, d.name, d.model]
  return words.filter((w) => w && !['*', '-'].includes(w)).map((w) => w.replace(/\\(.)/g, '$1').replaceAll('_', ' ')).join(' ')
}
export const imageSearchUrl = (d) => `https://www.google.com/search?udm=2&q=${encodeURIComponent(imageWords(d))}`
