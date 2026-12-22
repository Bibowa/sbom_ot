import { sevKey } from './ui/theme.js'

// user: undefined while checking the session, null = show the login page
// drafts: customer notifications waiting to be sent (sidebar badge)
export const ui = $state({ error: '', user: undefined, drafts: 0 })

export async function api(path, opts = {}) {
  ui.error = ''
  const r = await fetch('/api' + path, opts)
  const body = r.headers.get('content-type')?.includes('json') ? await r.json() : null
  if (r.status === 401) ui.user = null
  if (!r.ok) {
    ui.error = typeof body?.detail === 'string' ? body.detail : r.statusText
    throw new Error(ui.error)
  }
  return body
}

export const can = (key) => ui.user.permissions.includes(key)

export async function loadNotifications() {
  const r = await api('/notifications')
  ui.drafts = r.items.filter((n) => n.status === 'draft' && n.count).length
  return r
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

export const OPEN = ['in_triage', 'affected']  // finding states still to handle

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

// advisory links come from external feeds: never render javascript:/data: hrefs
export const safeUrl = (u) => (/^https?:\/\//i.test(u ?? '') ? u : undefined)

// device image search: words of the CPE (vendor, product, version), else vendor + name + order number
export function imageWords(d) {
  const p = (d.cpe ?? '').split(':')
  const words = p.length >= 5 ? [p[3], p[4], p[5]] : [d.vendor, d.name, d.model]
  return words.filter((w) => w && !['*', '-'].includes(w)).map((w) => w.replace(/\\(.)/g, '$1').replaceAll('_', ' ')).join(' ')
}
export const imageSearchUrl = (d) => `https://www.google.com/search?udm=2&q=${encodeURIComponent(imageWords(d))}`
