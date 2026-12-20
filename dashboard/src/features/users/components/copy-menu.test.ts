import { describe, expect, test } from 'bun:test'

import { COPY_MENU, isDownloadOnly } from './copy-menu'

// The per-user "copy" menu. Every item is named by its protocol alone, lowercase, the way the clients
// name themselves; the OpenVPN item used to say "Copy OpenVPN link" and stood out.

describe('the copy menu', () => {
  test('every item is named by its protocol, and "openvpn" is one of them', () => {
    expect(COPY_MENU.map(item => item.label)).toEqual([
      'links',
      'links (base64)',
      'xray',
      'wireguard',
      'clash',
      'clash-meta',
      'outline',
      'sing-box',
      'openvpn',
      'telegram',
    ])
  })

  test('wireguard, clash, clash-meta and sing-box are downloaded; everything else is copied', () => {
    for (const label of ['wireguard', 'clash', 'clash-meta', 'sing-box']) expect(isDownloadOnly(label)).toBe(true)
    for (const label of ['links', 'links (base64)', 'xray', 'outline', 'openvpn', 'telegram']) expect(isDownloadOnly(label)).toBe(false)
  })

  test('each item carries the path of the subscription route it takes', () => {
    expect(Object.fromEntries(COPY_MENU.map(item => [item.label, item.path]))).toMatchObject({
      links: 'links',
      'links (base64)': 'links_base64',
      'clash-meta': 'clash_meta',
      'sing-box': 'sing_box',
      openvpn: 'openvpn',
      telegram: 'telegram',
    })
  })
})
