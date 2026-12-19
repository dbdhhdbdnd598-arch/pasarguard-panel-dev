import { test } from 'node:test'
import assert from 'node:assert/strict'
import { defineLocaleKeySuite } from './locale-key-scan.test-support'

// The section tabs hand their label keys to the shared SectionTabStrip, so the suite's source scan cannot
// follow those two; they are checked separately below.
defineLocaleKeySuite(
  'OpenVPN',
  /^coreEditor\.openvpn\.(?!tab\.)/,
  ['coreEditor.openvpn.pki.confirmTitle', 'coreEditor.openvpn.field.networkHint', 'coreEditor.openvpn.issue.port', 'coreEditor.openvpn.instance.add'],
)

test('OpenVPN: the section tab labels exist in every locale', () => {
  for (const locale of ['en', 'fa', 'ru', 'zh']) {
    const messages = JSON.parse(readFileSync(new URL(`../../../../public/statics/locales/${locale}.json`, import.meta.url), 'utf8'))
    for (const key of ['coreEditor.openvpn.tab.servers', 'coreEditor.openvpn.tab.pki']) {
      const value = key.split('.').reduce<unknown>((node, part) => (node as Record<string, unknown>)[part], messages)
      assert.equal(typeof value, 'string', `${key} missing in ${locale}`)
      assert.notEqual((value as string).trim(), '', `${key} is empty in ${locale}`)
    }
  }
})

import { readFileSync } from 'node:fs'
