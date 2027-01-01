import { afterAll, describe, expect, test } from 'bun:test'

import { applyBrand, brandDescription, DEFAULT_BRAND } from './brand'

// "PasarGuard Management Dashboard" names the panel; with a panel of the operator's own it must say
// so. The translation files carry such sentences with a {{brand}} slot.

// bun runs without a browser; the module only ever touches document.title. Defined for this file
// only, and removed afterwards so other test files see the environment they expect.
const hadDocument = 'document' in globalThis
const previousDocument = globalThis.document
Object.defineProperty(globalThis, 'document', { value: { title: '' }, configurable: true, writable: true })

afterAll(() => {
  if (hadDocument) {
    Object.defineProperty(globalThis, 'document', { value: previousDocument, configurable: true, writable: true })
  } else {
    delete (globalThis as { document?: unknown }).document
  }
})

describe('a sentence that names the panel', () => {
  test('keeps the product name when the panel has no brand of its own', () => {
    applyBrand(DEFAULT_BRAND)

    expect(brandDescription('{{brand}} Management Dashboard')).toBe('PasarGuard Management Dashboard')
  })

  test('carries the brand in place of the product name', () => {
    applyBrand({ name: 'UDP | NENIX', logo: null })

    expect(brandDescription('{{brand}} Management Dashboard')).toBe('UDP | NENIX Management Dashboard')
    expect(brandDescription('داشبورد مدیریت {{brand}}')).toBe('داشبورد مدیریت UDP | NENIX')
  })

  test('a sentence without the slot is left as it is', () => {
    applyBrand({ name: 'UDP | NENIX', logo: null })

    expect(brandDescription('Monitor system performance and manage user accounts')).toBe('Monitor system performance and manage user accounts')
  })
})
