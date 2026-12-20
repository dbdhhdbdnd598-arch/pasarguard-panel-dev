import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  buildOpenVpnAllUrl,
  buildOpenVpnCoreUrl,
  buildOpenVpnDownloadFileName,
  buildOpenVpnZipFileName,
  canDownloadOpenVpnConfig,
  openVpnMenuItems,
} from '@/utils/subscription-config'

const ORIGIN = 'https://panel.example.net'
const SUB = 'https://vpn.example.net/sub/AbC123'

test('a core\u2019s file is asked for by its id, on the public subscription URL', () => {
  assert.equal(buildOpenVpnCoreUrl(SUB, 7, ORIGIN), 'https://vpn.example.net/sub/AbC123/openvpn?core=7')
  assert.equal(buildOpenVpnCoreUrl('/sub/AbC123', 7, ORIGIN), 'https://panel.example.net/sub/AbC123/openvpn?core=7')
})

test('the zip of every core is the openvpn path with /all', () => {
  assert.equal(buildOpenVpnAllUrl(SUB, ORIGIN), 'https://vpn.example.net/sub/AbC123/openvpn/all')
  assert.equal(buildOpenVpnAllUrl('/sub/AbC123/', ORIGIN), 'https://panel.example.net/sub/AbC123/openvpn/all')
})

test('the zip is named after the user', () => {
  assert.equal(buildOpenVpnZipFileName('ali'), 'ali-openvpn.zip')
  assert.equal(buildOpenVpnZipFileName('a/b'), 'a-b-openvpn.zip')
})

test('a core\u2019s file is named after the user and the core, file-system safe', () => {
  assert.equal(buildOpenVpnDownloadFileName('ali', 'Amsterdam 1'), 'ali-openvpn-amsterdam-1.ovpn')
  assert.equal(buildOpenVpnDownloadFileName('ali', 'NL/01'), 'ali-openvpn-nl-01.ovpn')
  assert.equal(buildOpenVpnDownloadFileName('ali', 'تهران'), 'ali-openvpn-openvpn.ovpn')
  // Without a core: today's default download, unchanged.
  assert.equal(buildOpenVpnDownloadFileName('ali'), 'ali-openvpn.ovpn')
})

test('the menu: a user with two cores', () => {
  const items = openVpnMenuItems(SUB, [
    { id: 9, name: 'Tehran' },
    { id: 7, name: 'Amsterdam' },
  ])
  assert.deepEqual(
    items.map(item => item.kind),
    ['copy-link', 'download', 'copy-link', 'qr', 'download', 'copy-link', 'qr', 'download-all', 'copy-link', 'qr'],
  )
  // The bare link stays first: it is what OpenVPN Connect imports.
  assert.equal(items[0]?.url, 'https://vpn.example.net/sub/AbC123/openvpn')
  // Cores in the order the panel lists them, each with its three actions, then the all-cores row.
  const cores = items.filter(item => item.core)
  assert.deepEqual(cores.map(item => item.core?.name), ['Tehran', 'Tehran', 'Tehran', 'Amsterdam', 'Amsterdam', 'Amsterdam'])
  assert.equal(cores[0]?.url, 'https://vpn.example.net/sub/AbC123/openvpn?core=9')
  assert.equal(cores[3]?.url, 'https://vpn.example.net/sub/AbC123/openvpn?core=7')
  // The last three items are the all-cores row: download, copy link, QR, all for the same zip.
  const all = items.slice(-3)
  assert.deepEqual(
    all.map(item => [item.kind, item.url, item.core]),
    [
      ['download-all', 'https://vpn.example.net/sub/AbC123/openvpn/all', undefined],
      ['copy-link', 'https://vpn.example.net/sub/AbC123/openvpn/all', undefined],
      ['qr', 'https://vpn.example.net/sub/AbC123/openvpn/all', undefined],
    ],
  )
  // A core's items carry the core they are for; the bare link carries none.
  assert.deepEqual(cores.map(item => item.core?.name), ['Tehran', 'Tehran', 'Tehran', 'Amsterdam', 'Amsterdam', 'Amsterdam'])
  assert.equal(items[0]?.core, undefined)
})

test('the menu: a user with one core', () => {
  const items = openVpnMenuItems(SUB, [{ id: 7, name: 'Only' }])
  assert.equal(items.filter(item => item.core).length, 3)
  assert.equal(items.filter(item => item.url.endsWith('/all')).length, 3)
})

test('the menu: a user without OpenVPN gets nothing', () => {
  assert.deepEqual(openVpnMenuItems(SUB, []), [])
  assert.deepEqual(openVpnMenuItems(SUB, undefined), [])
})

test('the actions are offered only to a user who holds OpenVPN credentials', () => {
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: 'ali' } } }), true)
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: '' } } }), false)
  assert.equal(canDownloadOpenVpnConfig(null), false)
})
