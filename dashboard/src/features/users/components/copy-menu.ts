import { Cat, Code, GlobeLock, Link, ListTree, Send } from 'lucide-react'

import { MihomoIcon, SingboxIcon, WireguardIcon, XrayIcon } from '@/components/icons/format-icons'
import type { ComponentType } from 'react'

import type { SubscriptionContentFormat } from '@/utils/subscription-config'

/** What the per-user "copy" menu does with an item. */
export type CopyMenuAction = 'copy' | 'download' | 'copy-link'

export type CopyMenuItem = {
  /** The item's name: the protocol alone, lowercase, the way the clients name themselves. */
  label: string
  /** The last path segment of the subscription route the item takes. */
  path: string
  action: CopyMenuAction
  icon: ComponentType<{ className?: string }>
}

/**
 * The per-user "copy" menu, in order.
 *
 * `copy` and `download` fetch the client format of that name from the user's subscription. `download` is
 * for the formats a file is made for (WireGuard, the Clash family, sing-box); the rest are copied as text.
 * `copy-link` is OpenVPN's: what is copied is the subscription's `/openvpn` link, which a VPN app imports
 * by URL, not the profile's text.
 *
 * `telegram` copies the subscription's `/telegram` route: the user's Telegram proxy links alone, one per
 * line, because Telegram adds a proxy one link at a time and cannot import a list mixed with other configs.
 */
export const COPY_MENU: CopyMenuItem[] = [
  { label: 'links', path: 'links', action: 'copy', icon: ListTree },
  { label: 'links (base64)', path: 'links_base64', action: 'copy', icon: Code },
  { label: 'xray', path: 'xray', action: 'copy', icon: XrayIcon },
  { label: 'wireguard', path: 'wireguard', action: 'download', icon: WireguardIcon },
  { label: 'clash', path: 'clash', action: 'download', icon: Cat },
  { label: 'clash-meta', path: 'clash_meta', action: 'download', icon: MihomoIcon },
  { label: 'outline', path: 'outline', action: 'copy', icon: GlobeLock },
  { label: 'sing-box', path: 'sing_box', action: 'download', icon: SingboxIcon },
  { label: 'openvpn', path: 'openvpn', action: 'copy-link', icon: Link },
  { label: 'telegram', path: 'telegram', action: 'copy', icon: Send },
]

/** Whether an item is one the menu downloads rather than copies. */
export const isDownloadOnly = (label: string): boolean =>
  COPY_MENU.find(item => item.label === label)?.action === 'download'

/** The item of a label, if the menu has it. */
export const copyMenuItem = (label: string): CopyMenuItem | undefined => COPY_MENU.find(item => item.label === label)

/** The path an item takes; `openvpn` and `telegram` are not client formats, so they are looked up by label. */
export const copyMenuPath = (label: string): string => copyMenuItem(label)?.path ?? label

/** The client formats the menu fetches through the admin API (everything but the two copy-link routes). */
export const COPY_MENU_FORMATS = COPY_MENU.filter(item => item.action !== 'copy-link').map(
  item => item.path,
) as SubscriptionContentFormat[]
