import { test } from 'node:test'
import assert from 'node:assert/strict'

import { buildOpenVpnLink, canDownloadOpenVpnConfig } from '@/utils/subscription-config'

const ORIGIN = 'https://panel.example.net'
const SUB = 'https://vpn.example.net/sub/AbC123'

// The one OpenVPN link of the users menu: the zip of every profile, which a browser downloads when the link is
// opened. It is the public subscription URL as the panel issued it, never rewritten to the dashboard's own origin.
test('the OpenVPN link is the subscription URL with /openvpn/all appended', () => {
  assert.equal(buildOpenVpnLink(SUB, ORIGIN), 'https://vpn.example.net/sub/AbC123/openvpn/all')
  assert.equal(buildOpenVpnLink('https://vpn.example.net/sub/AbC123/', ORIGIN), 'https://vpn.example.net/sub/AbC123/openvpn/all')
})

test('a path-only subscription URL is resolved against the origin the dashboard is opened on, so the link is absolute', () => {
  assert.equal(buildOpenVpnLink('/sub/AbC123', ORIGIN), 'https://panel.example.net/sub/AbC123/openvpn/all')
})

test('there is no link without a subscription URL', () => {
  assert.equal(buildOpenVpnLink('', ORIGIN), '')
  assert.equal(buildOpenVpnLink(null, ORIGIN), '')
  assert.equal(buildOpenVpnLink(undefined, ORIGIN), '')
})

test('the link is offered only to a user who holds OpenVPN credentials', () => {
  // How many cores the user can reach makes no difference: there is one link, and the zip holds what they can reach.
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: 'ali' } } }), true)
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: '' } } }), false)
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: 7 } } }), false)
  assert.equal(canDownloadOpenVpnConfig(null), false)
})
