import { useSyncExternalStore } from 'react'

import { brandName, subscribeBrand } from './brand'

/** The panel's name, as the sidebar shows it next to the logo; re-renders when the panel answers. */
export function useBrandName(): string {
  return useSyncExternalStore(subscribeBrand, brandName, brandName)
}
