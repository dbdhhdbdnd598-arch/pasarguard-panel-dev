import { describe, expect, test } from 'bun:test'

import {
  OPENVPN_ALLOWED_TLS_GROUPS,
  OPENVPN_ALLOWED_TLS_VERSIONS_MIN,
  OPENVPN_MAX_RENEG_SEC,
  OPENVPN_MAX_SOCKET_BUFFER,
  OPENVPN_MIN_SOCKET_BUFFER,
  createDefaultOpenVpnInstance,
  getOpenVpnPersistConfig,
  openVpnConfigToDraft,
  openVpnInstanceIssues,
} from './openvpn-config'

// The server-side settings of an instance (node 2e7debc): the draft carries them, the stored shape does,
// and the bounds are the node's own.

const EVERY_SETTING = {
  clientToClient: true,
  tcpNodelay: false,
  renegSec: 7200,
  sndbuf: 393216,
  rcvbuf: 262144,
  verb: 4,
  tlsVersionMin: '1.2',
  tlsGroups: ['secp384r1', 'X25519'],
} as const

describe('the server-side settings: defaults', () => {
  test('a new instance leaves every setting at what OpenVPN does by itself', () => {
    const instance = createDefaultOpenVpnInstance()
    expect(instance.clientToClient).toBe(false)
    expect(instance.tcpNodelay).toBe(true)
    expect(instance.renegSec).toBe(0)
    expect(instance.sndbuf).toBe(0)
    expect(instance.rcvbuf).toBe(0)
    expect(instance.verb).toBe(0)
    expect(instance.tlsVersionMin).toBe('')
    expect(instance.tlsGroups).toEqual([])
  })

  test('the allow-lists are the node\'s, to the letter', () => {
    expect([...OPENVPN_ALLOWED_TLS_VERSIONS_MIN]).toEqual(['1.2', '1.3'])
    expect([...OPENVPN_ALLOWED_TLS_GROUPS]).toEqual([
      'X25519',
      'X448',
      'secp256r1',
      'secp384r1',
      'secp521r1',
      'prime256v1',
      'brainpoolP256r1',
      'brainpoolP384r1',
      'brainpoolP512r1',
    ])
    expect(OPENVPN_MAX_RENEG_SEC).toBe(86400)
    expect(OPENVPN_MIN_SOCKET_BUFFER).toBe(65536)
    expect(OPENVPN_MAX_SOCKET_BUFFER).toBe(1 << 24)
  })
})

describe('the server-side settings: the stored shape', () => {
  test('every setting survives the round trip through the API shape', () => {
    const stored = {
      instances: [
        {
          tag: 'a',
          protocol: 'udp',
          port: 1194,
          network: '10.8.0.0/24',
          cipher: 'AES-256-GCM',
          auth: 'SHA256',
          keepalive: '10 60',
          max_clients: 0,
          dns_servers: [],
          redirect_gateway: false,
          tun_mtu: 0,
          client_to_client: true,
          tcp_nodelay: false,
          reneg_sec: 7200,
          sndbuf: 393216,
          rcvbuf: 262144,
          verb: 4,
          tls_version_min: '1.2',
          tls_groups: ['secp384r1', 'X25519'],
        },
      ],
    }
    const result = openVpnConfigToDraft(stored)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.draft.instances[0]).toMatchObject(EVERY_SETTING)

    const persisted = getOpenVpnPersistConfig(result.draft, { isNew: false })
    expect(persisted.ok).toBe(true)
    if (!persisted.ok) return
    expect(persisted.config.instances[0]).toMatchObject({
      client_to_client: true,
      tcp_nodelay: false,
      reneg_sec: 7200,
      sndbuf: 393216,
      rcvbuf: 262144,
      verb: 4,
      tls_version_min: '1.2',
      tls_groups: ['secp384r1', 'X25519'],
    })
  })

  test('a core stored before these settings existed reads as all-unset, and saves without them', () => {
    const old = { instances: [{ tag: 'a', protocol: 'udp', port: 1194, network: '10.8.0.0/24' }] }
    const result = openVpnConfigToDraft(old)
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.draft.instances[0].tcpNodelay).toBe(true)
    const persisted = getOpenVpnPersistConfig(result.draft, { isNew: false })
    expect(persisted.ok).toBe(true)
    if (!persisted.ok) return
    const first = persisted.config.instances[0] as Record<string, unknown>
    expect(first.tcp_nodelay).toBe(true)
    expect(first.client_to_client).toBe(false)
    expect(first.tls_groups).toEqual([])
  })
})

describe('the server-side settings: validation', () => {
  const valid = { ...createDefaultOpenVpnInstance(), tag: 'a' }

  test('a value the node would refuse is an issue, in the field that holds it', () => {
    expect(openVpnInstanceIssues({ ...valid, renegSec: -1 })).toEqual(['renegSec'])
    expect(openVpnInstanceIssues({ ...valid, renegSec: 86401 })).toEqual(['renegSec'])
    expect(openVpnInstanceIssues({ ...valid, renegSec: 1.5 })).toEqual(['renegSec'])
    expect(openVpnInstanceIssues({ ...valid, sndbuf: 1024 })).toEqual(['sndbuf'])
    expect(openVpnInstanceIssues({ ...valid, sndbuf: (1 << 24) + 1 })).toEqual(['sndbuf'])
    expect(openVpnInstanceIssues({ ...valid, rcvbuf: 1024 })).toEqual(['rcvbuf'])
    expect(openVpnInstanceIssues({ ...valid, verb: 12 })).toEqual(['verb'])
    expect(openVpnInstanceIssues({ ...valid, verb: -1 })).toEqual(['verb'])
    expect(openVpnInstanceIssues({ ...valid, tlsVersionMin: '1.0' as never })).toEqual(['tlsVersionMin'])
    expect(openVpnInstanceIssues({ ...valid, tlsVersionMin: '1.3-or-1.2' as never })).toEqual(['tlsVersionMin'])
    expect(openVpnInstanceIssues({ ...valid, tlsGroups: ['bogus-curve'] as never })).toEqual(['tlsGroups'])
    expect(openVpnInstanceIssues({ ...valid, tlsGroups: ['secp384r1;drop'] as never })).toEqual(['tlsGroups'])
  })

  test('the node\'s bounds are accepted, and 0 means unset', () => {
    expect(openVpnInstanceIssues({ ...valid, renegSec: 0 })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, renegSec: 86400 })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, sndbuf: 0 })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, sndbuf: 65536 })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, sndbuf: 1 << 24 })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, verb: 0 })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, verb: 11 })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, tlsVersionMin: '' })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, tlsVersionMin: '1.3' })).toEqual([])
    expect(openVpnInstanceIssues({ ...valid, tlsGroups: [] })).toEqual([])
  })
})
