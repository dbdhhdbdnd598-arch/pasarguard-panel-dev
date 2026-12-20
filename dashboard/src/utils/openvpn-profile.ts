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

/** The default download: one `<username>-openvpn.ovpn`, with characters no file system accepts replaced. */
export const buildOpenVpnDownloadFileName = (username: string) => {
  // Whitespace becomes a hyphen, which can leave one at either end; the WireGuard helper keeps those, so they are trimmed here.
  const name = sanitizeFileNameSegment(username).replace(/^-+|-+$/g, '')
  return name ? `${name}-openvpn.ovpn` : 'openvpn.ovpn'
}
