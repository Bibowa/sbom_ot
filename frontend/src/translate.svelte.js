// Italian reading of the vendors' remedies (backend services/translate.py): tr(text) gives the original at once and
// the translation as soon as it arrives; on = false shows the originals. The choice is remembered.
import { json } from './api.svelte.js'

export const it = $state({ on: localStorage.getItem('translate') !== '0', busy: false, failed: '', done: {} })
const asked = new Set()
let queue = []

export function tr(text) {
  if (!it.on || !text) return text
  const t = it.done[text]
  if (t === undefined && !asked.has(text)) {
    asked.add(text)
    if (queue.push(text) === 1) setTimeout(run)  // after the page has asked for all of its texts
  }
  return t ?? text
}

async function run() {
  if (it.busy) return
  it.busy = true
  try {
    while (queue.length) {
      const texts = queue.splice(0, 5)  // a few at a time: the first ones show without waiting for the last
      const r = await fetch('/api/translate', json('POST', { texts }))
      if (!r.ok) throw new Error()
      const out = await r.json()
      texts.forEach((t, i) => (it.done[t] = out.texts[i]))
    }
    it.failed = ''
  } catch {
    it.failed = 'Traduzione non disponibile: testi in lingua originale.'
    queue = []
    asked.clear()
    Object.keys(it.done).forEach((t) => asked.add(t))
  } finally { it.busy = false }
}

export function toggle() {
  it.on = !it.on
  it.failed = ''
  localStorage.setItem('translate', it.on ? '1' : '0')
}
