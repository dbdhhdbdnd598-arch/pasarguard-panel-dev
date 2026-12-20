import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { TFunction } from 'i18next'

import { buildSubscriptionDialogItems } from '@/utils/subscription-config'

const t = ((key: string, options?: Record<string, unknown>) => (typeof options?.defaultValue === 'string' ? options.defaultValue : key)) as unknown as TFunction

test('the dialog lists the user\u2019s links as they are, each with its name and address', () => {
  const items = buildSubscriptionDialogItems('vless://b@198.51.100.7:443#NL-1\n', '', t)

  assert.deepEqual(
    items.map(item => [item.config, item.name, item.address]),
    [['vless://b@198.51.100.7:443#NL-1', 'NL-1', '198.51.100.7']],
  )
})

test('with an OpenVPN link the zip is one more entry, first, named as the format it is', () => {
  // The zip carries the user's OpenVPN credentials, so it is one entry: there is nothing to split per core.
  const items = buildSubscriptionDialogItems('vless://b@198.51.100.7:443#NL-1\n', 'https://vpn.example.net/sub/AbC123/openvpn/all', t)

  assert.deepEqual(
    items.map(item => [item.config, item.name, item.address, item.isLink]),
    [
      ['https://vpn.example.net/sub/AbC123/openvpn/all', 'OpenVPN (.zip)', 'vpn.example.net', true],
      ['vless://b@198.51.100.7:443#NL-1', 'NL-1', '198.51.100.7', undefined],
    ],
  )
})

test('a user without OpenVPN gets no OpenVPN entry; an OpenVPN-only user still gets theirs', () => {
  assert.equal(
    buildSubscriptionDialogItems('vless://b@198.51.100.7:443#NL-1\n', '', t).some(item => item.name.includes('OpenVPN')),
    false,
  )
  assert.equal(buildSubscriptionDialogItems('', '', t).length, 0)
  // OpenVPN only (no v2ray links): the entry is still offered, so the QR button is useful for them too.
  assert.equal(buildSubscriptionDialogItems('', 'https://vpn.example.net/sub/AbC123/openvpn/all', t).length, 1)
})
