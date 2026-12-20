// Mirrors the panel's app/core/openvpn.py, which is the node's allow-list: the node writes these values into
// the file OpenVPN parses after matching them exactly, and refuses anything else.
export const OPENVPN_CIPHERS = ['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305'] as const
export const OPENVPN_AUTHS = ['SHA256', 'SHA384', 'SHA512'] as const
export const OPENVPN_PROTOCOLS = ['udp', 'tcp'] as const

export const OPENVPN_MAX_CLIENTS = 4294967295
export const OPENVPN_MIN_TUN_MTU = 576
export const OPENVPN_MAX_TUN_MTU = 9000
export const OPENVPN_MAX_INSTANCES = 16
// The server-side settings (node 2e7debc), with the node's own bounds.
export const OPENVPN_MAX_RENEG_SEC = 86400
export const OPENVPN_MIN_SOCKET_BUFFER = 65536
export const OPENVPN_MAX_SOCKET_BUFFER = 1 << 24
export const OPENVPN_MAX_VERB = 11
export const OPENVPN_ALLOWED_TLS_VERSIONS_MIN = ['1.2', '1.3'] as const
export const OPENVPN_ALLOWED_TLS_GROUPS = [
  'X25519',
  'X448',
  'secp256r1',
  'secp384r1',
  'secp521r1',
  'prime256v1',
  'brainpoolP256r1',
  'brainpoolP384r1',
  'brainpoolP512r1',
] as const
export type OpenVpnTlsVersionMin = (typeof OPENVPN_ALLOWED_TLS_VERSIONS_MIN)[number]
export type OpenVpnTlsGroup = (typeof OPENVPN_ALLOWED_TLS_GROUPS)[number]
const MIN_PREFIX_BITS = 24
const MAX_PREFIX_BITS = 30

const TAG_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/
const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

export type OpenVpnProtocol = (typeof OPENVPN_PROTOCOLS)[number]
export type OpenVpnCipher = (typeof OPENVPN_CIPHERS)[number]
export type OpenVpnAuth = (typeof OPENVPN_AUTHS)[number]

/** One server instance as it is edited; `toStoredInstance` gives the shape the API stores. */
export type OpenVpnInstanceDraft = {
  tag: string
  protocol: OpenVpnProtocol
  port: number
  network: string
  cipher: OpenVpnCipher
  auth: OpenVpnAuth
  keepalive: string
  /** 0 is unlimited. */
  maxClients: number
  dnsServers: string[]
  redirectGateway: boolean
  /** 0 is OpenVPN's default. */
  tunMtu: number
  /** Let clients reach each other through the server. Off: most users only need the server's route out. */
  clientToClient: boolean
  /** On: it only lowers latency on tcp, and OpenVPN accepts the directive on udp without effect. */
  tcpNodelay: boolean
  /** Seconds between key renegotiations; 0 is OpenVPN's default (3600). */
  renegSec: number
  /** Socket buffers in bytes; 0 leaves them to the system. */
  sndbuf: number
  rcvbuf: number
  /** The server's own log level; 0 is the node's default (3). */
  verb: number
  /** The lowest TLS version clients may use; '' is OpenVPN's default. */
  tlsVersionMin: OpenVpnTlsVersionMin | ''
  /** The groups the TLS handshake may use, in order of preference; [] is OpenSSL's own list. */
  tlsGroups: OpenVpnTlsGroup[]
}

export type OpenVpnInstanceField = keyof OpenVpnInstanceDraft

/** What the editor knows about the PKI. The server key never reaches the dashboard, sealed or not. */
export type OpenVpnPkiStatus = {
  generated: boolean
  /** Tells two PKIs apart at a glance: a checksum of the public CA, not a cryptographic fingerprint. */
  caReference: string | null
}

export type OpenVpnCoreDraft = {
  instances: OpenVpnInstanceDraft[]
  pki: OpenVpnPkiStatus
}

export const createDefaultOpenVpnInstance = (): OpenVpnInstanceDraft => ({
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

export const createNewOpenVpnDraft = (): OpenVpnCoreDraft => ({
  instances: [createDefaultOpenVpnInstance()],
  pki: { generated: false, caReference: null },
})

/** A 32-bit FNV-1a of the CA as two hex groups. Synchronous and tiny, which a digest over WebCrypto is not. */
export function caReference(caCert: string | null | undefined): string | null {
  if (!caCert) return null
  let hash = 0x811c9dc5
  for (let index = 0; index < caCert.length; index++) {
    hash ^= caCert.charCodeAt(index)
    hash = Math.imul(hash, 0x01000193)
  }
  const hex = (hash >>> 0).toString(16).padStart(8, '0')
  return `${hex.slice(0, 4)}-${hex.slice(4)}`
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isFilledString(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}

export function readOpenVpnPublicPki(pki: unknown): OpenVpnPkiStatus {
  if (!isRecord(pki)) return { generated: false, caReference: null }
  const generated = [pki.ca_cert, pki.server_cert, pki.tls_crypt_key].every(isFilledString)
  return { generated, caReference: generated && isFilledString(pki.ca_cert) ? caReference(pki.ca_cert) : null }
}

function choice<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value) ? (value as T) : fallback
}

function storedInteger(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isInteger(value) ? value : fallback
}

function storedChoices<T extends string>(value: unknown, allowed: readonly T[]): T[] {
  if (!Array.isArray(value)) return []
  const known = allowed as readonly string[]
  return value.filter((entry): entry is T => typeof entry === 'string' && known.includes(entry))
}

/**
 * The stored core config as a draft. Only `instances` and the public PKI status cross into the editor: a
 * stored `pki` also holds the sealed server key, which the dashboard must never carry.
 */
export function openVpnConfigToDraft(raw: unknown): { ok: true; draft: OpenVpnCoreDraft } | { ok: false; message: string } {
  const config = isRecord(raw) ? raw : {}
  if (!Array.isArray(config.instances)) {
    return { ok: false, message: 'instances must be a list of server instances' }
  }
  const instances = config.instances.map(value => {
    const instance = isRecord(value) ? value : {}
    const fallback = createDefaultOpenVpnInstance()
    return {
      tag: typeof instance.tag === 'string' ? instance.tag : fallback.tag,
      protocol: choice(instance.protocol, OPENVPN_PROTOCOLS, fallback.protocol),
      port: storedInteger(instance.port, fallback.port),
      network: typeof instance.network === 'string' ? instance.network : fallback.network,
      cipher: choice(instance.cipher, OPENVPN_CIPHERS, fallback.cipher),
      auth: choice(instance.auth, OPENVPN_AUTHS, fallback.auth),
      keepalive: typeof instance.keepalive === 'string' ? instance.keepalive : fallback.keepalive,
      maxClients: storedInteger(instance.max_clients, fallback.maxClients),
      dnsServers: Array.isArray(instance.dns_servers) ? instance.dns_servers.filter((entry): entry is string => typeof entry === 'string') : [],
      redirectGateway: instance.redirect_gateway === true,
      tunMtu: storedInteger(instance.tun_mtu, fallback.tunMtu),
      clientToClient: instance.client_to_client === true,
      // null, or a core stored before the field existed, is "not turned off": the node writes it then.
      tcpNodelay: instance.tcp_nodelay !== false,
      renegSec: storedInteger(instance.reneg_sec, fallback.renegSec),
      sndbuf: storedInteger(instance.sndbuf, fallback.sndbuf),
      rcvbuf: storedInteger(instance.rcvbuf, fallback.rcvbuf),
      verb: storedInteger(instance.verb, fallback.verb),
      tlsVersionMin: choice(instance.tls_version_min, OPENVPN_ALLOWED_TLS_VERSIONS_MIN, fallback.tlsVersionMin),
      tlsGroups: storedChoices(instance.tls_groups, OPENVPN_ALLOWED_TLS_GROUPS),
    } satisfies OpenVpnInstanceDraft
  })
  return { ok: true, draft: { instances, pki: readOpenVpnPublicPki(config.pki) } }
}

function ipv4ToNumber(value: string): number | null {
  const match = IPV4_PATTERN.exec(value)
  if (!match) return null
  const octets = match.slice(1).map(Number)
  // Each octet is written in full ("0", not "00"), the way Python's ipaddress prints it.
  if (match.slice(1).some(text => text.length > 1 && text.startsWith('0'))) return null
  return octets.every(octet => octet <= 255) ? ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0 : null
}

/** A strict IPv4 CIDR whose host bits are zero, with a prefix the panel accepts. */
function parseNetwork(value: string): { base: number; prefix: number } | null {
  const slash = value.lastIndexOf('/')
  if (slash === -1) return null
  const base = ipv4ToNumber(value.slice(0, slash))
  const prefixText = value.slice(slash + 1)
  if (base === null || !/^\d{1,2}$/.test(prefixText)) return null
  const prefix = Number(prefixText)
  if (prefix < MIN_PREFIX_BITS || prefix > MAX_PREFIX_BITS) return null
  const size = 2 ** (32 - prefix)
  return base % size === 0 ? { base, prefix } : null
}

/** `"30 90"` from `" 30   90 "`, or null when the text is not two integers with the timeout at least the interval. */
export function normalizeKeepalive(value: string): string | null {
  const match = /^(\d+)\s+(\d+)$/.exec(value.trim().replace(/\s+/g, ' '))
  if (!match) return null
  const interval = Number(match[1])
  const timeout = Number(match[2])
  return interval > 0 && timeout >= interval ? `${interval} ${timeout}` : null
}

/** The invalid fields of one instance, in field order. */
export function openVpnInstanceIssues(instance: OpenVpnInstanceDraft): OpenVpnInstanceField[] {
  const issues: OpenVpnInstanceField[] = []
  if (!TAG_PATTERN.test(instance.tag.trim())) issues.push('tag')
  if (!Number.isInteger(instance.port) || instance.port < 1 || instance.port > 65535) issues.push('port')
  if (!parseNetwork(instance.network.trim())) issues.push('network')
  if (!(OPENVPN_CIPHERS as readonly string[]).includes(instance.cipher)) issues.push('cipher')
  if (!(OPENVPN_AUTHS as readonly string[]).includes(instance.auth)) issues.push('auth')
  if (!normalizeKeepalive(instance.keepalive)) issues.push('keepalive')
  if (!Number.isInteger(instance.maxClients) || instance.maxClients < 0 || instance.maxClients > OPENVPN_MAX_CLIENTS) issues.push('maxClients')
  // An empty entry is a row the admin has not filled in yet and is dropped on save.
  if (!instance.dnsServers.every(entry => entry.trim() === '' || ipv4ToNumber(entry.trim()) !== null)) issues.push('dnsServers')
  const mtu = instance.tunMtu
  if (!Number.isInteger(mtu) || (mtu !== 0 && (mtu < OPENVPN_MIN_TUN_MTU || mtu > OPENVPN_MAX_TUN_MTU))) issues.push('tunMtu')
  if (!Number.isInteger(instance.renegSec) || instance.renegSec < 0 || instance.renegSec > OPENVPN_MAX_RENEG_SEC) issues.push('renegSec')
  for (const field of ['sndbuf', 'rcvbuf'] as const) {
    const value = instance[field]
    if (!Number.isInteger(value) || (value !== 0 && (value < OPENVPN_MIN_SOCKET_BUFFER || value > OPENVPN_MAX_SOCKET_BUFFER))) issues.push(field)
  }
  if (!Number.isInteger(instance.verb) || instance.verb < 0 || instance.verb > OPENVPN_MAX_VERB) issues.push('verb')
  if (instance.tlsVersionMin !== '' && !(OPENVPN_ALLOWED_TLS_VERSIONS_MIN as readonly string[]).includes(instance.tlsVersionMin)) issues.push('tlsVersionMin')
  if (!instance.tlsGroups.every(group => (OPENVPN_ALLOWED_TLS_GROUPS as readonly string[]).includes(group))) issues.push('tlsGroups')
  return issues
}

function toStoredInstance(instance: OpenVpnInstanceDraft) {
  return {
    tag: instance.tag.trim(),
    protocol: instance.protocol,
    port: instance.port,
    network: instance.network.trim(),
    cipher: instance.cipher,
    auth: instance.auth,
    keepalive: normalizeKeepalive(instance.keepalive) ?? instance.keepalive.trim(),
    max_clients: instance.maxClients,
    dns_servers: instance.dnsServers.map(entry => entry.trim()).filter(entry => entry !== ''),
    redirect_gateway: instance.redirectGateway,
    tun_mtu: instance.tunMtu,
    client_to_client: instance.clientToClient,
    tcp_nodelay: instance.tcpNodelay,
    reneg_sec: instance.renegSec,
    sndbuf: instance.sndbuf,
    rcvbuf: instance.rcvbuf,
    verb: instance.verb,
    tls_version_min: instance.tlsVersionMin,
    tls_groups: instance.tlsGroups,
  }
}

export type OpenVpnStoredInstance = ReturnType<typeof toStoredInstance>

export type OpenVpnPersistResult = { ok: true; config: { instances: OpenVpnStoredInstance[]; pki: 'generate' | 'keep' } } | { ok: false; issues: string[] }

/**
 * The config sent to the API. `pki` is an instruction, never certificate material: the panel generates the PKI
 * of a new core and keeps the stored one when an existing core is edited, so a port change does not invalidate
 * every client.
 */
export function getOpenVpnPersistConfig(draft: OpenVpnCoreDraft, { isNew }: { isNew: boolean }): OpenVpnPersistResult {
  if (draft.instances.length === 0 || draft.instances.length > OPENVPN_MAX_INSTANCES) return { ok: false, issues: ['instances'] }

  const issues: string[] = []
  const seenTags = new Set<string>()
  const seenPorts = new Set<number>()
  const networks: { base: number; prefix: number }[] = []

  draft.instances.forEach((instance, index) => {
    const push = (field: OpenVpnInstanceField | 'instances') => {
      const path = `instances.${index}.${field}`
      if (!issues.includes(path)) issues.push(path)
    }

    for (const field of openVpnInstanceIssues(instance)) push(field)

    const tag = instance.tag.trim()
    if (seenTags.has(tag)) push('tag')
    seenTags.add(tag)
    if (seenPorts.has(instance.port)) push('port')
    seenPorts.add(instance.port)

    const network = parseNetwork(instance.network.trim())
    if (network) {
      if (networks.some(other => overlaps(other, network))) push('network')
      networks.push(network)
    }
  })

  if (issues.length > 0) return { ok: false, issues }
  return { ok: true, config: { instances: draft.instances.map(toStoredInstance), pki: isNew ? 'generate' : 'keep' } }
}

function overlaps(a: { base: number; prefix: number }, b: { base: number; prefix: number }): boolean {
  const size = 2 ** (32 - Math.min(a.prefix, b.prefix))
  return Math.floor(a.base / size) === Math.floor(b.base / size)
}

/**
 * The PKI status out of `GET /api/core/{id}/openvpn`. The generated client types that endpoint's body as
 * `unknown`, so the public pieces are picked defensively and nothing else of the body is kept.
 */
export function readServerPki(serverConfig: unknown): OpenVpnPkiStatus {
  if (!isRecord(serverConfig)) return { generated: false, caReference: null }
  return readOpenVpnPublicPki(serverConfig.pki)
}

type CoreLike = { type?: string | null; config?: unknown }

/** Every instance tag of the OpenVPN cores. An instance is one server, and its tag is the inbound hosts and groups name. */
export function openVpnInboundTags(cores: readonly CoreLike[] | null | undefined): Set<string> {
  const tags = new Set<string>()
  for (const core of cores ?? []) {
    if (core.type !== 'openvpn') continue
    const parsed = openVpnConfigToDraft(core.config)
    if (!parsed.ok) continue
    for (const instance of parsed.draft.instances) {
      if (instance.tag.trim()) tags.add(instance.tag.trim())
    }
  }
  return tags
}

type GroupLike = { id: number; inbound_tags?: string[] | null }

/** Whether any of the selected groups reaches an OpenVPN inbound. A group with no tags at all reaches every inbound. */
export function groupReachesOpenVpn(groups: readonly GroupLike[] | null | undefined, selectedGroupIds: readonly number[], cores: readonly CoreLike[] | null | undefined): boolean {
  if (selectedGroupIds.length === 0) return false
  const openVpnTags = openVpnInboundTags(cores)
  if (openVpnTags.size === 0) return false
  const selected = new Set(selectedGroupIds)
  return (groups ?? []).some(group => {
    if (!selected.has(group.id)) return false
    const tags = group.inbound_tags ?? []
    return tags.length === 0 || tags.some(tag => openVpnTags.has(tag))
  })
}
