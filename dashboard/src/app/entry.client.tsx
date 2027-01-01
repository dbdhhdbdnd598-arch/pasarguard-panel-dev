import App from '@/app/App'
import { fetchBrand } from '@/lib/brand'
import { installChunkLoadRecovery } from '@/utils/chunk-recovery'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'

installChunkLoadRecovery()
fetchBrand()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
