import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

// `userDialog.proxySettings` is itself a leaf ("Proxy Settings"), so its children are stored as flat keys
// (`"proxySettings.mtprotoSecret"`). The shared locale-key suite resolves keys by walking dots and cannot
// read that shape, so these keys get the same checks with the lookup this namespace uses.
const LOCALES = ['en', 'fa', 'ru', 'zh'] as const
const KEYS = [
  'userDialog.proxySettings.openvpnHint',
  'userDialog.proxySettings.openvpnPassword',
  'userDialog.proxySettings.openvpnPasswordPlaceholder',
  'userDialog.proxySettings.openvpnPasswordPlaceholderNew',
  'userDialog.proxySettings.openvpnPasswordInvalid',
  'userDialog.proxySettings.generateOpenVpnPassword',
  'userDialog.proxySettings.openvpnGenerated',
  'userDialog.proxySettings.openvpnMaxConnections',
  'userDialog.proxySettings.openvpnLimitInvalid',
  'userDialog.proxySettings.openvpnLimitHint',
]
const DASHES = /[\u2013\u2014]/

const messages = Object.fromEntries(
  LOCALES.map(locale => [locale, JSON.parse(readFileSync(new URL('../../../../public/statics/locales/' + locale + '.json', import.meta.url), 'utf8'))]),
) as Record<(typeof LOCALES)[number], { userDialog: Record<string, unknown> }>

const text = (locale: (typeof LOCALES)[number], key: string): string => {
  const value = messages[locale].userDialog[key.replace(/^userDialog\./, '')]
  assert.equal(typeof value, 'string', `${key} missing in ${locale}`)
  return value as string
}

test('OpenVPN user settings: strings exist in every locale, with no en or em dash', () => {
  for (const locale of LOCALES) {
    for (const key of KEYS) {
      const value = text(locale, key)
      assert.notEqual(value.trim(), '', `${key} is empty in ${locale}`)
      assert.doesNotMatch(value, DASHES, `${key} in ${locale} contains an en or em dash`)
    }
  }
})

test('OpenVPN user settings: sentences are translated and placeholders survive', () => {
  for (const key of KEYS) {
    const english = text('en', key)
    if (english.includes(' ')) {
      for (const locale of ['fa', 'ru', 'zh'] as const) assert.notEqual(text(locale, key), english, `${key} in ${locale} is still English`)
    }
    for (const placeholder of english.match(/\{\{\w+\}\}/g) ?? []) {
      for (const locale of LOCALES) assert.ok(text(locale, key).includes(placeholder), `${key} in ${locale} lost ${placeholder}`)
    }
  }
})
