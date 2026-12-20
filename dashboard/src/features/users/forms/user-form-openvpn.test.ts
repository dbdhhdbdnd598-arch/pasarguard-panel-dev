import { test } from 'node:test'
import assert from 'node:assert/strict'

import { openVpnSettingsSchema, openVpnSettingsToForm, proxyTableInputSchema } from '@/features/users/forms/user-form'
import { buildOpenVpnDownloadFileName, buildOpenVpnProfileUrl, buildOpenVpnSplitUrl, canDownloadOpenVpnConfig } from '@/utils/subscription-config'

test('the OpenVPN settings accept a password and a limit, and leave both out', () => {
  assert.equal(openVpnSettingsSchema.safeParse({}).success, true)
  assert.equal(openVpnSettingsSchema.safeParse({ password: 'a-password', max_concurrent_connections: 3 }).success, true)
  assert.equal(openVpnSettingsSchema.safeParse({ password: null }).success, true)
})

test('a password must be one line of at most 256 characters', () => {
  assert.equal(openVpnSettingsSchema.safeParse({ password: 'line\nbreak' }).success, false)
  assert.equal(openVpnSettingsSchema.safeParse({ password: 'line\rbreak' }).success, false)
  assert.equal(openVpnSettingsSchema.safeParse({ password: 'x'.repeat(256) }).success, true)
  assert.equal(openVpnSettingsSchema.safeParse({ password: 'x'.repeat(257) }).success, false)
})

test('the concurrent-connection limit is a whole number from 0 (unlimited) to the uint32 maximum', () => {
  const limit = (max_concurrent_connections: unknown) => openVpnSettingsSchema.safeParse({ max_concurrent_connections })
  assert.equal(limit(0).success, true)
  assert.equal(limit(4294967295).success, true)
  assert.equal(limit(4294967296).success, false)
  assert.equal(limit(-1).success, false)
  assert.equal(limit(1.5).success, false)
  assert.equal(limit('3').success, false)
  const failed = limit(-1)
  assert.equal(failed.success, false)
  if (!failed.success) assert.equal(failed.error.issues[0]?.message, 'userDialog.proxySettings.openvpnLimitInvalid')
})

test('a username is never taken from the form: the panel names the user', () => {
  const parsed = openVpnSettingsSchema.safeParse({ username: 'chosen-by-admin', password: 'p' })
  assert.equal(parsed.success, true)
  if (parsed.success) assert.equal('username' in parsed.data, false)
})

test('the OpenVPN settings are an optional part of the proxy settings', () => {
  assert.equal(proxyTableInputSchema.safeParse({ openvpn: { max_concurrent_connections: 2 } }).success, true)
  assert.equal(proxyTableInputSchema.safeParse({ openvpn: { max_concurrent_connections: -2 } }).success, false)
})

const withOpenVpn = (openvpn: Record<string, unknown> | undefined) => ({ id: 7, username: 'ali', proxy_settings: openvpn ? { openvpn } : {} })

test('the .ovpn download is offered only to a user who holds OpenVPN credentials', () => {
  assert.equal(canDownloadOpenVpnConfig(withOpenVpn({ username: 'pg-7', max_concurrent_connections: 0 })), true)
  assert.equal(canDownloadOpenVpnConfig(withOpenVpn({ username: null, max_concurrent_connections: 0 })), false)
  assert.equal(canDownloadOpenVpnConfig(withOpenVpn(undefined)), false)
  assert.equal(canDownloadOpenVpnConfig({ id: 7, username: 'ali' }), false)
  assert.equal(canDownloadOpenVpnConfig({ id: 7, username: 'ali', proxy_settings: { openvpn: 'not-an-object' } } as never), false)
})

test('the download is one .ovpn named after the user, with unsafe characters replaced', () => {
  assert.equal(buildOpenVpnDownloadFileName('ali'), 'ali-openvpn.ovpn')
  assert.equal(buildOpenVpnDownloadFileName('a/b\\c:d*e?f"g<h>i|j'), 'a-b-c-d-e-f-g-h-i-j-openvpn.ovpn')
  assert.equal(buildOpenVpnDownloadFileName('  spaced   name  '), 'spaced-name-openvpn.ovpn')
  assert.equal(buildOpenVpnDownloadFileName(''), 'openvpn.ovpn')
  assert.equal(buildOpenVpnDownloadFileName('یوزر'), 'یوزر-openvpn.ovpn')
})

const ORIGIN = 'https://panel.example.net'

// The admin copies this link to hand it to a user, whose OpenVPN Connect fetches it from wherever they are.
// So it is the public subscription URL, never rewritten to the dashboard's own origin the way a same-origin
// fetch is.
test('the OpenVPN link is the subscription URL with the openvpn path appended', () => {
  assert.equal(buildOpenVpnProfileUrl('https://vpn.example.net/sub/AbC123', ORIGIN), 'https://vpn.example.net/sub/AbC123/openvpn')
  assert.equal(buildOpenVpnProfileUrl('https://vpn.example.net/sub/AbC123/', ORIGIN), 'https://vpn.example.net/sub/AbC123/openvpn')
})

test('a path-only subscription URL is resolved against the origin the dashboard is opened on', () => {
  assert.equal(buildOpenVpnProfileUrl('/sub/AbC123', ORIGIN), 'https://panel.example.net/sub/AbC123/openvpn')
})

test('there is no link without a subscription URL', () => {
  assert.equal(buildOpenVpnProfileUrl('', ORIGIN), '')
  assert.equal(buildOpenVpnProfileUrl(null, ORIGIN), '')
  assert.equal(buildOpenVpnProfileUrl(undefined, ORIGIN), '')
  assert.equal(buildOpenVpnSplitUrl(null, ORIGIN), '')
})

test('the split link is the OpenVPN link with the two-file variant for OpenVPN 2.4 and 2.5', () => {
  assert.equal(buildOpenVpnSplitUrl('https://vpn.example.net/sub/AbC123', ORIGIN), 'https://vpn.example.net/sub/AbC123/openvpn?variant=split')
})

test('an issued username is what makes the download available, however long or short', () => {
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: 'pg-1' } } }), true)
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: '' } } }), false)
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: 7 } } }), false)
  assert.equal(canDownloadOpenVpnConfig(null), false)
})

// The admin's user response carries the stored password, so the dialog shows it in edit mode the way it shows the
// MTProto secret: the field is filled, and an untouched field saves the same password back.
test('the edit form is filled with the OpenVPN password the API returns', () => {
  assert.deepEqual(openVpnSettingsToForm({ username: 'ali', password: 'stored-pass', max_concurrent_connections: 2 }), {
    password: 'stored-pass',
    max_concurrent_connections: 2,
  })
})

test('a user without a password gets an empty field, not the string "null"', () => {
  // The panel answers null for a user who has no OpenVPN password; the field must read as empty so that "leave
  // empty" keeps its meaning (keep the current one, or generate one for a new user).
  assert.deepEqual(openVpnSettingsToForm({ username: null, password: null, max_concurrent_connections: 0 }), {
    password: undefined,
    max_concurrent_connections: 0,
  })
  assert.deepEqual(openVpnSettingsToForm(undefined), undefined)
})

test('the username is neither shown nor sent: it is the user\'s own username, named by the panel', () => {
  // The OpenVPN username is the user's panel username, so the dialog has no field for it and the form never
  // carries one back, whatever an API client puts in.
  const form = openVpnSettingsToForm({ username: 'ali', password: 'stored-pass', max_concurrent_connections: 0 })
  assert.equal('username' in (form ?? {}), false)
  const parsed = proxyTableInputSchema.safeParse({ openvpn: { username: 'typed-by-admin', password: 'p', max_concurrent_connections: 1 } })
  assert.equal(parsed.success, true)
  if (parsed.success) assert.equal('username' in parsed.data.openvpn!, false)
})
