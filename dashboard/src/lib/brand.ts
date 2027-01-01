// What the panel calls itself in the browser: its name and, when the operator installed one, its logo.
// The panel answers GET /api/brand; unset, it names the product, and the dashboard looks as it ships.

export type Brand = {
  name: string
  logo: string | null
}

export const DEFAULT_BRAND: Brand = { name: 'PasarGuard', logo: null }

// Absolute: the dashboard is served under /dashboard/, and every other call the SPA makes is /api/…
export const BRAND_URL = '/api/brand'

const listeners = new Set<() => void>()
let current: Brand = DEFAULT_BRAND

function normalize(brand: Partial<Brand> | null | undefined): Brand {
  const name = typeof brand?.name === 'string' ? brand.name.trim() : ''
  if (!name) {
    return DEFAULT_BRAND
  }
  return { name, logo: typeof brand?.logo === 'string' && brand.logo ? brand.logo : null }
}

/** Make brand the dashboard's name and tab title, and tell the sidebar about it. */
export function applyBrand(brand: Partial<Brand> | null | undefined): void {
  current = normalize(brand)
  document.title = current.name
  for (const listener of listeners) {
    listener()
  }
}

export function brandName(): string {
  return current.name
}

/** Fill the {{brand}} slot of a translated sentence with the panel's name, as i18next would. */
export function brandDescription(sentence: string): string {
  return sentence.split('{{brand}}').join(current.name)
}

export function subscribeBrand(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

/** Ask the panel once. A panel that cannot be reached leaves the dashboard as it ships. */
export async function fetchBrand(): Promise<Brand> {
  try {
    const response = await fetch(BRAND_URL, { headers: { accept: 'application/json' } })
    if (!response.ok) {
      applyBrand(DEFAULT_BRAND)
      return DEFAULT_BRAND
    }
    const brand = normalize(await response.json())
    applyBrand(brand)
    return brand
  } catch {
    applyBrand(DEFAULT_BRAND)
    return DEFAULT_BRAND
  }
}
