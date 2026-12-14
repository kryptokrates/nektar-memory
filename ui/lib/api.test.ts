import test from 'node:test'
import assert from 'node:assert/strict'
import { privacyLabel, shortHash, formatTime } from './api.ts'

test('privacyLabel maps levels to Locked Vault, Public, and Private', () => {
  assert.deepEqual(privacyLabel(80, false), { label: 'Locked Vault (L80)', kind: 'vault' })
  assert.deepEqual(privacyLabel(95, false), { label: 'Locked Vault (L80)', kind: 'vault' })
  assert.deepEqual(privacyLabel(0, true), { label: 'Public (L0)', kind: 'ok' })
  assert.deepEqual(privacyLabel(20, false), { label: 'Private (L20)', kind: 'neutral' })
})

test('shortHash truncates long hex digests cleanly', () => {
  assert.equal(shortHash(''), '—')
  assert.equal(shortHash('abcdef', 12), 'abcdef')
  assert.equal(shortHash('0123456789abcdef0123', 10), '0123456789…')
})

test('formatTime handles empty and unix seconds', () => {
  assert.equal(formatTime(0), '—')
  const rendered = formatTime(1700000000)
  assert.ok(rendered.length > 4)
})
