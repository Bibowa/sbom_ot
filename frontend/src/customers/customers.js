// contract state (services/notify.py contract_state) -> pill class and text
const CLS = { attivo: 'ok', 'in scadenza': 'queue', scaduto: 'err' }
export const contractPill = (c) => [CLS[c.contract_state] ?? '',
  { assente: 'senza contratto', futuro: 'non ancora attivo' }[c.contract_state] ?? c.contract_state]
export const day = (d) => (d ? d.split('-').reverse().join('/') : '—')
export const daysText = (n) => (n == null ? '' : n < 0 ? `scaduto da ${-n} g` : n === 0 ? 'scade oggi' : `tra ${n} g`)
export const MIN_SEV = [['LOW', 'Tutte'], ['MEDIUM', 'Media o superiore'], ['HIGH', 'Alta o superiore'], ['CRITICAL', 'Solo critica']]
