// Pure OpenVPN link and file-name helpers, kept apart from subscription-config.ts so they carry no
// dependency on the dashboard's HTTP layer or on `window`.

const sanitizeFileNameSegment = (value: string) =>
  value
    // eslint-disable-next-line no-control-regex -- control characters are exactly what must not reach a file name
    .replace(/[<>:"/\\|?*\u0000-\u001f]/g, '-')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^\.+|\.+$/g, '')
    .trim()

const withOrigin = (subscribeUrl: string, origin: string) => (subscribeUrl.startsWith('/') ? `${origin}${subscribeUrl}` : subscribeUrl)

/**
 * The link a user pastes into OpenVPN Connect's "URL" field: their subscription URL plus `/openvpn`,
 * which serves the one-file profile with the credentials inline.
 *
 * It is the public subscription URL as the panel issued it, with its own domain. The same-origin URL
 * the dashboard fetches through is rewritten to the panel's origin, which a user's app cannot reach.
 * `origin` resolves a path-only subscription URL, as the panel hands out when no prefix is configured.
 */
export const buildOpenVpnProfileUrl = (subscribeUrl: string | null | undefined, origin: string) => {
  if (!subscribeUrl) return ''
  return `${withOrigin(String(subscribeUrl), origin).replace(/\/+$/, '')}/openvpn`
}

/** The two-file zip for OpenVPN 2.4 / 2.5 and OpenWrt, which refuse the inline credentials. */
export const buildOpenVpnSplitUrl = (subscribeUrl: string | null | undefined, origin: string) => {
  const profileUrl = buildOpenVpnProfileUrl(subscribeUrl, origin)
  return profileUrl ? `${profileUrl}?variant=split` : ''
}

/** A user gets the OpenVPN actions only when the panel has issued them credentials. The response shows the username, never the password. */
export const canDownloadOpenVpnConfig = (user: unknown) => {
  const settings = (user as { proxy_settings?: { openvpn?: unknown } } | null | undefined)?.proxy_settings?.openvpn
  const username = (settings as { username?: unknown } | null | undefined)?.username
  return typeof settings === 'object' && settings !== null && typeof username === 'string' && username.trim() !== ''
}

/**
 * The download's file name: one `<username>-openvpn.ovpn`, with characters no file system accepts replaced.
 * With a core, that core's file, `<username>-openvpn-<core>.ovpn`, the core's name made a slug; a name that
 * keeps nothing of a file name falls back to the bare form.
 */
export const buildOpenVpnDownloadFileName = (username: string, coreName?: string) => {
  // Whitespace becomes a hyphen, which can leave one at either end; the WireGuard helper keeps those, so they are trimmed here.
  const name = sanitizeFileNameSegment(username).replace(/^-+|-+$/g, '')
  // The core's name is a slug the way the panel makes it: lower case, ASCII letters, digits and _ . - only,
  // so the file the browser saves carries the name the panel sends in the Content-Disposition.
  if (coreName) return `${name || 'openvpn'}-openvpn-${coreSlug(coreName)}.ovpn`
  return name ? `${name}-openvpn.ovpn` : 'openvpn.ovpn'
}

/** A core's name as the panel makes it a slug: lower case, ASCII letters, digits and _ . - only, or "openvpn". */
const coreSlug = (name: string) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '') || 'openvpn'

/** One core's `.ovpn`, by the core's id, on the public subscription URL: what the per-core links point at. */
export const buildOpenVpnCoreUrl = (subscribeUrl: string | null | undefined, coreId: number, origin: string) => {
  const profileUrl = buildOpenVpnProfileUrl(subscribeUrl, origin)
  return profileUrl ? `${profileUrl}?core=${coreId}` : ''
}

/** The zip holding one `.ovpn` per core the user can reach. */
export const buildOpenVpnAllUrl = (subscribeUrl: string | null | undefined, origin: string) => {
  const profileUrl = buildOpenVpnProfileUrl(subscribeUrl, origin)
  return profileUrl ? `${profileUrl}/all` : ''
}

export type OpenVpnMenuItem = {
  /** The bare link, or a core's file, or the zip of every core. */
  kind: 'copy-link' | 'download' | 'qr' | 'download-all'
  url: string
  /** Set for a core's file; the bare link and the zip have none. */
  core?: { id: number; name: string }
}

/**
 * The OpenVPN items of a user's menu, in the order they are shown: the bare link first, since it is what
 * OpenVPN Connect imports; then each core with Download, Copy link and QR; then the zip of every core with
 * the same three. `cores` are the cores the panel says the user can reach, in its order. No core to reach is
 * no OpenVPN access, so nothing is offered.
 */
export const openVpnMenuItems = (subscribeUrl: string | null | undefined, cores: { id: number; name: string }[] | undefined, origin = '') => {
  if (!subscribeUrl || !cores?.length) return []
  const items: OpenVpnMenuItem[] = []
  const bare = buildOpenVpnProfileUrl(subscribeUrl, origin)
  if (bare) items.push({ kind: 'copy-link', url: bare })
  for (const core of cores) {
    const url = buildOpenVpnCoreUrl(subscribeUrl, core.id, origin)
    items.push({ kind: 'download', url, core }, { kind: 'copy-link', url, core }, { kind: 'qr', url, core })
  }
  const all = buildOpenVpnAllUrl(subscribeUrl, origin)
  items.push({ kind: 'download-all', url: all }, { kind: 'copy-link', url: all }, { kind: 'qr', url: all })
  return items
}

export const buildOpenVpnZipFileName = (username: string) => `${sanitizeFileNameSegment(username).replace(/^-+|-+$/g, '') || 'openvpn'}-openvpn.zip`
