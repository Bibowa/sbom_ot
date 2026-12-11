// filter model shared by the advisories page and its components
export const EMPTY = { q: '', scope: 'id_title', category: '', source_id: '', type: '', severity: [], kev: false, eukev: false,
  epss_min: '', cvss_min: '', cvss_max: '', published_from: '', published_to: '', cwe: '', vector: '',
  with_findings: false, sort: 'modified', dir: 'desc', size: 50 }
export const ADVANCED = ['epss_min', 'cvss_min', 'cvss_max', 'published_from', 'published_to', 'cwe', 'vector', 'type']

const daysAgo = (n) => new Date(Date.now() - n * 864e5).toISOString().slice(0, 10)
// ready-made searches; the user's own are kept in this browser (localStorage)
export const PRESETS = [
  { name: 'Sfruttate attivamente (KEV)', f: { kev: true, sort: 'published' } },
  { name: 'Sfruttate secondo ENISA (EU KEV)', f: { eukev: true, sort: 'published' } },
  { name: 'Nei miei prodotti', f: { with_findings: true, sort: 'severity' } },
  { name: 'Critiche e alte, ultimi 30 giorni', f: { severity: ['CRITICAL', 'HIGH'], published_from: daysAgo(30), sort: 'published' } },
  { name: 'Da rete senza autenticazione', f: { vector: 'AV:N PR:N UI:N', cvss_min: '7', sort: 'cvss' } },
  { name: 'Probabile sfruttamento (EPSS ≥ 10%)', f: { epss_min: '0.1', sort: 'epss' } },
  { name: 'Advisory dei produttori OT', f: { category: 'Produttore', sort: 'published' } },
]

export const clone = (x) => JSON.parse(JSON.stringify(x))
// only what differs from the defaults: query string, "active filters" chips, saved searches
const blank = (v) => v === '' || v == null || v === false || (Array.isArray(v) && !v.length)
export const changed = (x) => Object.fromEntries(Object.entries(x).filter(([k, v]) =>
  !(blank(v) && blank(EMPTY[k])) && JSON.stringify(v) !== JSON.stringify(EMPTY[k])))
