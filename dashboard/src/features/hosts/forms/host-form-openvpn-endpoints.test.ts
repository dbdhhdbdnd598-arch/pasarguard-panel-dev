import { test } from 'node:test'
import assert from 'node:assert/strict'

import { HostFormSchema, normalizeOpenVpnEndpointsForApi } from './host-form.ts'

const validOpenVpnHost = (openvpn_endpoints?: unknown) => ({
  remark: 'Netherlands',
  address: ['198.51.100.1'],
  inbound_tag: 'ovpn-udp',
  security: 'inbound_default' as const,
  allowinsecure: false,
  is_disabled: false,
  random_user_agent: false,
  use_sni_as_host: false,
  priority: 1,
  ...(openvpn_endpoints !== undefined ? { openvpn_endpoints } : {}),
})

test('openvpn_endpoints is optional on the host form', () => {
  assert.equal(HostFormSchema.safeParse(validOpenVpnHost()).success, true)
  assert.equal(HostFormSchema.safeParse(validOpenVpnHost(undefined)).success, true)
  assert.equal(HostFormSchema.safeParse(validOpenVpnHost([])).success, true)
})

test('openvpn_endpoints accepts udp and tcp rows and keeps their order', () => {
  const endpoints = [
    { address: '198.51.100.1', port: 1194, protocol: 'udp' as const },
    { address: 'vpn.example.net', port: 443, protocol: 'tcp' as const },
  ]
  const parsed = HostFormSchema.safeParse(validOpenVpnHost(endpoints))
  assert.equal(parsed.success, true)
  assert.deepEqual(parsed.success ? parsed.data.openvpn_endpoints : null, endpoints)
})

test('openvpn_endpoints rejects bad addresses, out-of-range ports, unknown protocols and more than 32 rows', () => {
  const badAddress = HostFormSchema.safeParse(validOpenVpnHost([{ address: 'bad address', port: 1194, protocol: 'udp' }]))
  const directive = HostFormSchema.safeParse(validOpenVpnHost([{ address: 'a\nscript-security 2', port: 1194, protocol: 'udp' }]))
  const portZero = HostFormSchema.safeParse(validOpenVpnHost([{ address: '198.51.100.1', port: 0, protocol: 'udp' }]))
  const portHigh = HostFormSchema.safeParse(validOpenVpnHost([{ address: '198.51.100.1', port: 65536, protocol: 'udp' }]))
  const badProto = HostFormSchema.safeParse(validOpenVpnHost([{ address: '198.51.100.1', port: 1194, protocol: 'http' }]))
  const tooMany = HostFormSchema.safeParse(
    validOpenVpnHost(Array.from({ length: 33 }, (_, i) => ({ address: '198.51.100.1', port: 1000 + i, protocol: 'udp' }))),
  )

  assert.equal(badAddress.success, false)
  assert.equal(directive.success, false)
  assert.equal(portZero.success, false)
  assert.equal(portHigh.success, false)
  assert.equal(badProto.success, false)
  assert.equal(tooMany.success, false)
})

test('normalizeOpenVpnEndpointsForApi trims rows, drops blank rows, and returns undefined when none are left', () => {
  assert.equal(normalizeOpenVpnEndpointsForApi(undefined), undefined)
  assert.equal(normalizeOpenVpnEndpointsForApi([]), undefined)
  assert.equal(normalizeOpenVpnEndpointsForApi([{ address: '   ', port: 1194, protocol: 'udp' }]), undefined)
  assert.deepEqual(
    normalizeOpenVpnEndpointsForApi([
      { address: ' 198.51.100.1 ', port: 1194, protocol: 'udp' },
      { address: '', port: 443, protocol: 'tcp' },
      { address: 'vpn.example.net', port: 443, protocol: 'tcp' },
    ]),
    [
      { address: '198.51.100.1', port: 1194, protocol: 'udp' },
      { address: 'vpn.example.net', port: 443, protocol: 'tcp' },
    ],
  )
})
