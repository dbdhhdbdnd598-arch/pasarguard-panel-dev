import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

// These keys are flat keys at the root of the locale file (`"subscriptionModal.title"`), which the shared
// locale suite cannot walk, so they get the same checks with a flat lookup.
const LOCALES = ['en', 'fa', 'ru', 'zh'] as const
const KEYS = ['subscriptionModal.openvpn', 'configActions.copyLink', 'configActions.qrCode']
const DASHES = /[\u2013\u2014]/

const messages = Object.fromEntries(LOCALES.map(locale => [locale, JSON.parse(readFileSync(new URL('../../public/statics/locales/' + locale + '.json', import.meta.url), 'utf8'))])) as Record<
  (typeof LOCALES)[number],
  Record<string, unknown>
>

const text = (locale: (typeof LOCALES)[number], key: string): string => {
  const value = messages[locale][key]
  assert.equal(typeof value, 'string', `${key} missing in ${locale}`)
  return value as string
}

test('subscription dialog OpenVPN entry: strings exist in every locale, with no en or em dash', () => {
  for (const locale of LOCALES) {
    for (const key of KEYS) {
      const value = text(locale, key)
      assert.notEqual(value.trim(), '', `${key} is empty in ${locale}`)
      assert.doesNotMatch(value, DASHES, `${key} in ${locale} contains an en or em dash`)
    }
  }
})

// "OpenVPN (.zip)" is a proper noun and a file extension, identical across locales by design (as "OpenVPN" is elsewhere).
const PROPER_NOUN_KEYS = new Set(['subscriptionModal.openvpn'])

test('subscription dialog OpenVPN entry: sentences are translated and placeholders survive', () => {
  for (const key of KEYS) {
    const english = text('en', key)
    if (english.includes(' ') && !PROPER_NOUN_KEYS.has(key)) {
      for (const locale of ['fa', 'ru', 'zh'] as const) assert.notEqual(text(locale, key), english, `${key} in ${locale} is still English`)
    }
    for (const placeholder of english.match(/\{\{\w+\}\}/g) ?? []) {
      for (const locale of LOCALES) assert.ok(text(locale, key).includes(placeholder), `${key} in ${locale} lost ${placeholder}`)
    }
  }
})
