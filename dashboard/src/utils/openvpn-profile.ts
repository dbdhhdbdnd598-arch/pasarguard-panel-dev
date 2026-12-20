// Pure OpenVPN link helpers, kept apart from subscription-config.ts so they carry no dependency on the
// dashboard's HTTP layer or on `window`.

const withOrigin = (subscribeUrl: string, origin: string) => (subscribeUrl.startsWith('/') ? `${origin}${subscribeUrl}` : subscribeUrl)

/**
 * The one OpenVPN link of a user: their subscription URL plus `/openvpn/all`, which serves a zip holding one
 * `.ovpn` per core they can reach, each with the credentials inline. Opened in a browser it downloads; the
 * panel's own QR flow encodes the same URL.
 *
 * It is the public subscription URL as the panel issued it, with its own domain. The same-origin URL the
 * dashboard fetches through is rewritten to the panel's origin, which a user's browser cannot reach.
 * `origin` resolves a path-only subscription URL, as the panel hands out when no prefix is configured.
 */
export const buildOpenVpnLink = (subscribeUrl: string | null | undefined, origin: string) => {
  if (!subscribeUrl) return ''
  return `${withOrigin(String(subscribeUrl), origin).replace(/\/+$/, '')}/openvpn/all`
}

/** A user gets the OpenVPN link only when the panel has issued them credentials. The response shows the username, never the password. */
export const canDownloadOpenVpnConfig = (user: unknown) => {
  const settings = (user as { proxy_settings?: { openvpn?: unknown } } | null | undefined)?.proxy_settings?.openvpn
  const username = (settings as { username?: unknown } | null | undefined)?.username
  return typeof settings === 'object' && settings !== null && typeof username === 'string' && username.trim() !== ''
}
