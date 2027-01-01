import { afterAll, beforeEach, describe, expect, test } from 'bun:test'

import { applyBrand, brandName, DEFAULT_BRAND, fetchBrand } from './brand'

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

// The dashboard's name comes from the panel (PANEL_NAME), not from the translation files, so an
// operator who runs it under their own name sees that name in the tab and next to the logo.

describe('the brand', () => {
  beforeEach(() => {
    applyBrand(DEFAULT_BRAND)
  })

  test('without a brand from the panel the dashboard keeps the product name', () => {
    expect(brandName()).toBe('PasarGuard')
  })

  test('the brand from the panel becomes the name everywhere', () => {
    applyBrand({ name: 'UDP | NENIX', logo: null })

    expect(brandName()).toBe('UDP | NENIX')
    expect(document.title).toBe('UDP | NENIX')
  })

  test('the tab title carries the product name again when the brand is reset', () => {
    applyBrand({ name: 'UDP | NENIX', logo: null })

    applyBrand(DEFAULT_BRAND)

    expect(document.title).toBe('PasarGuard')
  })

  test('an empty or blank name from the panel is not a brand', () => {
    applyBrand({ name: '   ', logo: null })

    expect(brandName()).toBe('PasarGuard')
  })

  test('the panel is asked at the root, not under the dashboard path', async () => {
    let asked = ''
    globalThis.fetch = (async (url: string) => {
      asked = String(url)
      return new Response(JSON.stringify(DEFAULT_BRAND), { headers: { 'content-type': 'application/json' }, status: 200 })
    }) as unknown as typeof fetch

    await fetchBrand()

    // the SPA lives under /dashboard/; a relative path would resolve to /dashboard/api/brand
    expect(asked).toBe('/api/brand')
  })

  test('fetchBrand returns what the panel answered', async () => {
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ name: 'UDP | NENIX', logo: null }), {
        headers: { 'content-type': 'application/json' },
        status: 200,
      })) as unknown as typeof fetch

    expect(await fetchBrand()).toEqual({ name: 'UDP | NENIX', logo: null })
    expect(brandName()).toBe('UDP | NENIX')
  })

  test('when the panel cannot be reached the dashboard keeps the product name', async () => {
    applyBrand({ name: 'UDP | NENIX', logo: null })
    globalThis.fetch = (async () => new Response('nope', { status: 500 })) as unknown as typeof fetch

    expect(await fetchBrand()).toEqual(DEFAULT_BRAND)
    expect(brandName()).toBe('PasarGuard')
  })
})
