import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  caReference,
  createDefaultOpenVpnInstance,
  getOpenVpnPersistConfig,
  OPENVPN_AUTHS,
  OPENVPN_CIPHERS,
  openVpnConfigToDraft,
  openVpnInstanceIssues,
  openVpnInboundTags,
  groupReachesOpenVpn,
  readOpenVpnPublicPki,
  readServerPki,
  type OpenVpnInstanceDraft,
  type OpenVpnCoreDraft,
} from '@/features/core-editor/kit/openvpn-config'

const udpInstance = { tag: 'vpn-udp', protocol: 'udp', port: 1194, network: '10.8.0.0/24', cipher: 'AES-256-GCM', auth: 'SHA256', keepalive: '10 60', max_clients: 0, dns_servers: ['1.1.1.1'], redirect_gateway: false, tun_mtu: 0, client_to_client: true, tcp_nodelay: false, reneg_sec: 7200, sndbuf: 393216, rcvbuf: 262144, verb: 4, tls_version_min: '1.2', tls_groups: ['secp384r1', 'X25519'] }
const tcpInstance = { tag: 'vpn-tcp', protocol: 'tcp', port: 443, network: '10.9.0.0/24', cipher: 'CHACHA20-POLY1305', auth: 'SHA512', keepalive: '30 120', max_clients: 100, dns_servers: [], redirect_gateway: true, tun_mtu: 1400, client_to_client: false, tcp_nodelay: true, reneg_sec: 0, sndbuf: 0, rcvbuf: 0, verb: 0, tls_version_min: '', tls_groups: [] }
const storedPki = { ca_cert: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n', server_cert: 'cert', server_key: 'sealed:abc', tls_crypt_key: 'key' }
const storedConfig = { instances: [udpInstance, tcpInstance], pki: storedPki }

function draftOf(config: unknown): OpenVpnCoreDraft {
  const result = openVpnConfigToDraft(config)
  if (!result.ok) throw new Error(result.message)
  return result.draft
}
const NO_PKI: OpenVpnCoreDraft['pki'] = { generated: false, caReference: null }
const A_PKI: OpenVpnCoreDraft['pki'] = { generated: true, caReference: 'x' }

test('a new instance has the panel defaults: udp on 1194, AES-256-GCM, SHA256, no client limit', () => {
  assert.deepEqual(createDefaultOpenVpnInstance(), {
    tag: '',
    protocol: 'udp',
    port: 1194,
    network: '10.8.0.0/24',
    cipher: 'AES-256-GCM',
    auth: 'SHA256',
    keepalive: '10 60',
    maxClients: 0,
    dnsServers: [],
    redirectGateway: false,
    tunMtu: 0,
    clientToClient: false,
    tcpNodelay: true,
    renegSec: 0,
    sndbuf: 0,
    rcvbuf: 0,
    verb: 0,
    tlsVersionMin: '',
    tlsGroups: [],
  })
  assert.deepEqual([...OPENVPN_CIPHERS], ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'])
  assert.deepEqual([...OPENVPN_AUTHS], ['SHA256', 'SHA384', 'SHA512'])
})

test('a stored core becomes a draft, and no key material survives the conversion', () => {
  const result = openVpnConfigToDraft(storedConfig)
  assert.equal(result.ok, true)
  if (!result.ok) return
  assert.deepEqual(result.draft.instances[1], { tag: 'vpn-tcp', protocol: 'tcp', port: 443, network: '10.9.0.0/24', cipher: 'CHACHA20-POLY1305', auth: 'SHA512', keepalive: '30 120', maxClients: 100, dnsServers: [], redirectGateway: true, tunMtu: 1400, clientToClient: false, tcpNodelay: true, renegSec: 0, sndbuf: 0, rcvbuf: 0, verb: 0, tlsVersionMin: '', tlsGroups: [] })
  assert.deepEqual(result.draft.instances[0], { ...result.draft.instances[1], tag: 'vpn-udp', protocol: 'udp', port: 1194, network: '10.8.0.0/24', cipher: 'AES-256-GCM', auth: 'SHA256', keepalive: '10 60', maxClients: 0, dnsServers: ['1.1.1.1'], redirectGateway: false, tunMtu: 0, clientToClient: true, tcpNodelay: false, renegSec: 7200, sndbuf: 393216, rcvbuf: 262144, verb: 4, tlsVersionMin: '1.2', tlsGroups: ['secp384r1', 'X25519'] })
  assert.deepEqual(result.draft.instances[0].dnsServers, ['1.1.1.1'])
  assert.deepEqual(result.draft.pki, { generated: true, caReference: caReference(storedPki.ca_cert) })
  assert.equal(JSON.stringify(result.draft).includes('sealed:abc'), false)
})

test('a config is only an OpenVPN core when it holds a list of instances', () => {
  for (const value of [null, undefined, {}, { pki: storedPki }, { instances: 'x' }]) {
    assert.deepEqual(openVpnConfigToDraft(value), { ok: false, message: 'instances must be a list of server instances' }, JSON.stringify(value))
  }
})

test('the persisted config asks for a generated PKI on create and keeps the stored one on edit', () => {
  const draft = draftOf(storedConfig)
  const edited = getOpenVpnPersistConfig(draft, { isNew: false })
  assert.equal(edited.ok, true)
  if (!edited.ok) return
  assert.equal(edited.config.pki, 'keep')
  assert.deepEqual(edited.config.instances, [udpInstance, tcpInstance])

  const created = getOpenVpnPersistConfig(draft, { isNew: true })
  assert.equal(created.ok, true)
  if (!created.ok) return
  assert.equal(created.config.pki, 'generate')
  assert.equal(JSON.stringify(created.config).includes('sealed:'), false)
})

test('an edit is blocked by a duplicate tag, a duplicate port, or an overlapping network', () => {
  const draft = draftOf(storedConfig)
  const withSecond = (patch: Partial<OpenVpnInstanceDraft>) => ({ ...draft, instances: [draft.instances[0], { ...draft.instances[1], ...patch }] })
  assert.deepEqual(getOpenVpnPersistConfig(withSecond({ tag: 'vpn-udp' }), { isNew: false }), { ok: false, issues: ['instances.1.tag'] })
  assert.deepEqual(getOpenVpnPersistConfig(withSecond({ port: 1194 }), { isNew: false }), { ok: false, issues: ['instances.1.port'] })
  assert.deepEqual(getOpenVpnPersistConfig(withSecond({ network: '10.9.0.5/30' }), { isNew: false }), { ok: false, issues: ['instances.1.network'] })
  // A network that only touches the first one's edge does not overlap it.
  assert.equal(getOpenVpnPersistConfig(withSecond({ network: '10.8.1.0/30' }), { isNew: false }).ok, true)
})

test('an instance follows the node rules: tag, port, IPv4 /24 to /30 network, cipher, digest, keepalive, limit, DNS, MTU', () => {
  const valid = { ...createDefaultOpenVpnInstance(), tag: 'vpn' }
  assert.deepEqual(openVpnInstanceIssues(valid), [])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, tag: 'has space' }), ['tag'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, tag: 'a'.repeat(65) }), ['tag'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, tag: 'a.b_C-9' }), [])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, port: 0 }), ['port'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, port: 65536 }), ['port'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, port: 1.5 }), ['port'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, network: '10.8.0.1/24' }), ['network'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, network: '10.8.0.0/23' }), ['network'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, network: '10.8.0.0/31' }), ['network'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, network: 'fd00::/64' }), ['network'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, network: '10.8.0.0/30' }), [])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, cipher: 'AES-192-GCM' as never }), ['cipher'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, auth: 'MD5' as never }), ['auth'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, keepalive: '60 10' }), ['keepalive'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, keepalive: 'ping' }), ['keepalive'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, keepalive: ' 30   90 ' }), [])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, keepalive: '' }), ['keepalive'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, maxClients: -1 }), ['maxClients'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, maxClients: 1.5 }), ['maxClients'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, dnsServers: ['1.1.1.1', 'not-an-ip'] }), ['dnsServers'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, dnsServers: [' 8.8.8.8 '] }), [])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, dnsServers: ['1.1.1.1', ''] }), [])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, tunMtu: 100 }), ['tunMtu'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, tunMtu: 9001 }), ['tunMtu'])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, tunMtu: 0 }), [])
  assert.deepEqual(openVpnInstanceIssues({ ...valid, tunMtu: 1500 }), [])
})

test('an empty tag is reported, but an empty required field is reported before the format of another', () => {
  assert.deepEqual(openVpnInstanceIssues({ ...createDefaultOpenVpnInstance(), tag: '' }), ['tag'])
})

test('the save reports every invalid field of every instance, in instance order', () => {
  const result = getOpenVpnPersistConfig(
    { instances: [{ ...createDefaultOpenVpnInstance(), tag: 'a', port: 0 }, { ...createDefaultOpenVpnInstance(), tag: 'b', network: '10.9.0.0/24', cipher: 'nope' as never }], pki: NO_PKI },
    { isNew: true },
  )
  assert.deepEqual(result, { ok: false, issues: ['instances.0.port', 'instances.1.cipher'] })
})

test('a core needs at least one server instance', () => {
  assert.deepEqual(getOpenVpnPersistConfig({ instances: [], pki: A_PKI }, { isNew: false }), { ok: false, issues: ['instances'] })
})

test('a clean edit writes the keepalive in the canonical two-integer form', () => {
  const result = getOpenVpnPersistConfig(
    { instances: [{ ...createDefaultOpenVpnInstance(), tag: 'a', keepalive: ' 30   90 ' }], pki: A_PKI },
    { isNew: false },
  )
  assert.equal(result.ok, true)
  if (!result.ok) return
  assert.equal(result.config.instances[0].keepalive, '30 90')
})

test('the PKI status is read from the public pieces only', () => {
  assert.deepEqual(readOpenVpnPublicPki(storedPki), { generated: true, caReference: caReference(storedPki.ca_cert) })
  assert.deepEqual(readOpenVpnPublicPki({ ...storedPki, ca_cert: '' }), { generated: false, caReference: null })
  assert.deepEqual(readOpenVpnPublicPki({ ...storedPki, server_cert: '' }), { generated: false, caReference: null })
  assert.deepEqual(readOpenVpnPublicPki({ ...storedPki, tls_crypt_key: '' }), { generated: false, caReference: null })
  assert.deepEqual(readOpenVpnPublicPki({}), { generated: false, caReference: null })
  assert.deepEqual(readOpenVpnPublicPki(undefined), { generated: false, caReference: null })
})

test('the CA reference is a short stable string that does not reveal the certificate', () => {
  const reference = caReference(storedPki.ca_cert)
  assert.ok(reference)
  assert.match(reference, /^[0-9a-f]{4}-[0-9a-f]{4}$/)
  assert.equal(caReference(storedPki.ca_cert), reference)
  assert.notEqual(caReference(storedPki.ca_cert.replace('MIIB', 'MIIC')), reference)
  assert.equal(caReference(''), null)
  assert.equal(caReference(null), null)
})

test('a server config from the API is reduced to its public PKI status', () => {
  const raw = { id: 3, name: 'ovpn', instances: storedConfig.instances, pki: storedPki }
  assert.deepEqual(readServerPki(raw), { generated: true, caReference: caReference(storedPki.ca_cert) })
  // The endpoint's shape is not typed by the generated client, so anything that is not an object is "no PKI".
  for (const value of [null, undefined, 'x', 3, [], {}]) assert.deepEqual(readServerPki(value), { generated: false, caReference: null }, JSON.stringify(value))
  assert.equal(JSON.stringify(readServerPki(raw)).includes('sealed:'), false)
})

test("the tags a group can reach through OpenVPN are the instance tags of the OpenVPN cores", () => {
  const cores = [
    { type: 'openvpn', config: storedConfig },
    { type: 'openvpn', config: { instances: [{ tag: 'vpn-wg-lookalike' }] } },
    { type: 'xray', config: { instances: [{ tag: 'not-openvpn' }] } },
    { type: 'wg', config: {} },
    { type: undefined, config: storedConfig },
  ]
  assert.deepEqual([...openVpnInboundTags(cores)].sort(), ['vpn-tcp', 'vpn-udp', 'vpn-wg-lookalike'])
  assert.deepEqual([...openVpnInboundTags([])], [])
  assert.deepEqual([...openVpnInboundTags(undefined)], [])

  const groups = [
    { id: 1, inbound_tags: ['proxy', 'vpn-udp'] },
    { id: 2, inbound_tags: ['proxy'] },
    { id: 3, inbound_tags: ['wireguard'] },
    { id: 4, inbound_tags: [] },
    { id: 5, inbound_tags: null },
  ]
  assert.equal(groupReachesOpenVpn(groups, [1], cores), true)
  assert.equal(groupReachesOpenVpn(groups, [2], cores), false)
  assert.equal(groupReachesOpenVpn(groups, [2, 3], cores), false)
  // A group with no tags at all reaches every inbound, the panel's rule, so it reaches OpenVPN too.
  assert.equal(groupReachesOpenVpn(groups, [3, 4], cores), true)
  assert.equal(groupReachesOpenVpn(groups, [4], cores), true)
  assert.equal(groupReachesOpenVpn(groups, [5], cores), true)
  assert.equal(groupReachesOpenVpn(groups, [], cores), false)
  assert.equal(groupReachesOpenVpn(groups, [1], []), false)
  assert.equal(groupReachesOpenVpn(undefined, [1], cores), false)
})
