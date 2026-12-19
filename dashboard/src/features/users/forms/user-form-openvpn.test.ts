import { test } from 'node:test'
import assert from 'node:assert/strict'

import { openVpnSettingsSchema, proxyTableInputSchema } from '@/features/users/forms/user-form'
import { buildOpenVpnDownloadFileName, canDownloadOpenVpnConfig } from '@/utils/subscription-config'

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

test('the download is a zip named after the user, with unsafe characters replaced', () => {
  assert.equal(buildOpenVpnDownloadFileName('ali'), 'ali-openvpn.zip')
  assert.equal(buildOpenVpnDownloadFileName('a/b\\c:d*e?f"g<h>i|j'), 'a-b-c-d-e-f-g-h-i-j-openvpn.zip')
  assert.equal(buildOpenVpnDownloadFileName('  spaced   name  '), 'spaced-name-openvpn.zip')
  assert.equal(buildOpenVpnDownloadFileName(''), 'openvpn.zip')
  assert.equal(buildOpenVpnDownloadFileName('یوزر'), 'یوزر-openvpn.zip')
})

test('an issued username is what makes the download available, however long or short', () => {
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: 'pg-1' } } }), true)
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: '' } } }), false)
  assert.equal(canDownloadOpenVpnConfig({ proxy_settings: { openvpn: { username: 7 } } }), false)
  assert.equal(canDownloadOpenVpnConfig(null), false)
})
