import { defineLocaleKeySuite } from '@/features/core-editor/kit/locale-key-scan.test-support'

// The "Subscription page" section of the subscription settings: the brand and the texts a custom
// subscription page shows as its own.
defineLocaleKeySuite('Subscription page', /^settings\.subscriptions\.page\./, [
  'settings.subscriptions.page.title',
  'settings.subscriptions.page.brandName',
  'settings.subscriptions.page.logoUrl',
  'settings.subscriptions.page.brandColor',
  'settings.subscriptions.page.tagline',
  'settings.subscriptions.page.expired',
  'settings.subscriptions.page.footer',
  'settings.subscriptions.page.openvpnContent',
  'settings.subscriptions.page.wireguardContent',
])
